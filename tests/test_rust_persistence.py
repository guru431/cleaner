"""Check transaction boundaries shared by the Rust services and Python host."""
import sqlite3
import weakref

import pytest

from cleaner import settings_impact
from cleaner.core.restore import StreamRestorer, restore
from cleaner.core.types import EntityType, Policy
from cleaner.native import rust
from cleaner.service import ChatService, LiveAnswers
from cleaner.storage.repo import Item, StaleState


def test_native_session_records_preserve_binary_tokens_without_printing_them():
    from cleaner.storage.repo import Session, StudioSession, User

    user = User("id", "sample", "dummy-hash", "user", False)
    session = Session("hash", user.id, "dummy-csrf", "test")
    token = b"dummy-token\x00\xff"
    studio = StudioSession("issuer", "subject", "test", token)
    assert user.auth_source == "local" and session.created_at == ""
    assert studio.access_token_enc == token
    assert all("dummy" not in repr(row) for row in (user, session, studio))
    with pytest.raises(AttributeError):
        user.role = "admin"


def test_last_reader_finishes_deferred_checkpoint_on_exception(repo):
    with repo.reading():
        with pytest.raises(RuntimeError, match="interrupted"), repo.reading():
            assert repo._readers == 2
            assert repo.truncate_wal() == "deferred"
            raise RuntimeError("interrupted")
        assert repo._readers == 1 and repo._wal_due
    assert repo._readers == 0 and not repo._wal_due


def test_failed_preview_closes_its_snapshot_without_issuing_a_receipt(repo, monkeypatch):
    owner = repo.create_user("test", "hash", "admin")
    chat = repo.create_chat(owner, "Пример")
    ChatService(repo).add_input(chat, owner, "test@example.org")

    def interrupt(*args, **kwargs):
        assert repo._readers == 1
        raise RuntimeError("interrupted")

    monkeypatch.setattr(settings_impact, "sanitize", interrupt)
    with pytest.raises(RuntimeError, match="interrupted"):
        settings_impact.preview(repo, owner, {"kind": "policies", "policies": {"EMAIL": "block"}})
    assert repo._readers == 0 and not repo.settings_previews
    assert not repo.audit_events("settings_previewed")
    assert repo.delete_chat(chat) == "truncated"


def test_stale_chat_write_rolls_back_consumption_inside_validation(repo):
    owner = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(owner, "Пример")
    state, version = repo.load_state(chat)
    repo.save_manual_transfer(chat, "ticket", "digest", 0, state)
    repo.commit_chat(chat, state, version)

    def consume():
        assert repo.conn.in_transaction
        assert repo.consume_manual_transfer(chat, "ticket")

    answer = Item("answer", 0, "answer", "Ответ", "Ответ")
    with pytest.raises(StaleState):
        repo.commit_chat(chat, state, version, [answer], validate=consume)
    assert not repo.conn.in_transaction and not repo.items(chat)
    assert repo.manual_transfer(chat)["id"] == "ticket"
    repo.commit_chat(chat, state, version + 1, [answer], validate=consume)
    assert repo.manual_transfer(chat) is None and repo.item(chat, answer.id) is not None


def test_settings_receipt_survives_failure_at_commit(repo):
    admin = repo.create_user("sample", "hash", "admin")
    operation = {"kind": "policies", "policies": {"EMAIL": "block"}}
    receipt = settings_impact.preview(repo, admin, operation)["receipt"]
    # A deferred constraint is checked after the undo record and audit writes.
    repo.conn.executescript("""
        CREATE TABLE required_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE dependent(id INTEGER REFERENCES required_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER delayed_failure AFTER INSERT ON policies
        BEGIN INSERT INTO dependent VALUES (1); END;
    """)
    with pytest.raises(sqlite3.IntegrityError):
        settings_impact.apply(repo, admin, receipt)
    assert not repo.conn.in_transaction and receipt in repo.settings_previews
    assert repo.policies()[EntityType.EMAIL] is Policy.MASK
    assert repo.audit_events("policy_changed") == []
    repo.conn.execute("DROP TRIGGER delayed_failure")
    settings_impact.apply(repo, admin, receipt)
    assert receipt not in repo.settings_previews
    assert repo.policies()[EntityType.EMAIL] is Policy.BLOCK


def test_cancellation_keeps_job_identity_without_retaining_upload(repo):
    class Payload:
        pass

    class Pool:
        def submit_reserved(self, fn, args, reservation, *, cancelled, **fields):
            self.cancel = cancelled

    owner = repo.create_user("worker", "hash", "user")
    chat = repo.create_chat(owner, "Пример")
    item = repo.add_item(chat, Item("queued", 0, "input", "", None, source="file", status="queued"))
    pool = Pool()
    service = ChatService(repo)
    data = Payload()
    reference = weakref.ref(data)
    rust.submit_reserved(service, pool, service.process, (chat, item.id, owner, data), (None, owner, chat, "file"))
    del data
    assert reference() is None
    pool.cancel("Отменено")
    assert repo.item(chat, item.id).status == "failed"
    assert repo.audit_events("job_cancelled")[0].details == {"item_id": item.id}


def test_browser_subscription_finds_the_buffer_after_queuing(app, repo):
    owner = repo.create_user("worker", "hash", "user")
    chat = repo.create_chat(owner, "Пример")
    item = repo.add_item(chat, Item("answer", 0, "answer", "", None, source="api", status="queued"))
    stream = rust.AnswerSubscription(app.state, chat, item.id, 0, 10, StreamRestorer, None)
    assert stream.poll(app.state, lambda: 1) == ([": keepalive\n\n"], False)
    repo.set_item_status(chat, item.id, "running")
    assert not stream.poll(app.state, lambda: 2)[1]
    live = app.state.service.live.start(item.id)
    live.append("Фрагмент ")
    frames, done = stream.poll(app.state, lambda: 3)
    assert not done and any('"text": "Фрагмент "' in frame for frame in frames)
    repo.finish_answer(chat, item.id, "Фрагмент ", "done", {})
    app.state.service.live.finish(item.id)
    assert stream.poll(app.state, lambda: 4) == (["event: done\ndata: {}\n\n"], True)


def test_cancellation_storage_error_interrupts_streams_without_publishing_success(app, repo, monkeypatch):
    class Pool:
        def submit_reserved(self, fn, args, reservation, *, cancelled, **fields):
            self.cancel = cancelled

    def fail_write(*args, **kwargs):
        raise sqlite3.OperationalError("storage unavailable")

    owner = repo.create_user("worker", "hash", "user")
    chat = repo.create_chat(owner, "Пример")
    item = repo.add_item(chat, Item("answer", 0, "answer", "", None, source="api", status="queued"))
    pool, service = Pool(), app.state.service
    live = service.live.start(item.id)
    browser, api = [rust.AnswerSubscription(app.state, chat, item.id, 0, 10, StreamRestorer, fn)
                    for fn in (None, restore)]
    rust.submit_reserved(service, pool, service.run_send, (chat, item.id, owner), (None, owner, chat, "send"))
    monkeypatch.setattr(repo, "set_item_status", fail_write)
    with pytest.raises(sqlite3.OperationalError, match="storage unavailable"):
        pool.cancel("Отменено")
    assert repo.item_status(chat, item.id) == "queued" and not repo.audit_events("job_cancelled")
    assert not live.finished and service.live.get(item.id) is None
    assert browser.poll(app.state, lambda: 1) == (["event: timeout\ndata: {}\n\n"], True)
    frames, done = api.poll(app.state, lambda: 1)
    assert done and '"status": "failed"' in frames[0] and '"text": "", "raw": ""' in frames[0]


def test_early_cancellation_survives_worker_start_and_reentrant_close():
    active = LiveAnswers()
    answer = active.start("job")
    answer.stop("Отменено")
    assert active.start("job") is answer and answer.cancel.is_set()
    closed = []

    def close():
        closed.append(answer.text())
        active.finish("job")

    answer.on_open(close)
    assert closed == [""] and answer.finished
    assert active.get("job") is None
    active.cancel_all()
    assert answer.reason == "Отменено"
