"""SQLite records must remain interchangeable across application engines."""
from contextlib import closing, contextmanager
import hashlib
import sqlite3

import pytest

from cleaner import native
from cleaner.core.types import EntityType, Policy
from cleaner.storage import backup, codec, crypto, db, repo as repository
from cleaner.storage.repo import Item, LedgerEntry, Provider, StaleState


requires_rust = pytest.mark.skipif(native.rust is None, reason="CLEANER_CORE=rust")


@contextmanager
def _engine(monkeypatch, use_rust):
    with monkeypatch.context() as patch:
        for module in (repository, codec, crypto, db, backup):
            patch.setattr(module, "rust", native.rust if use_rust else None)
        yield


@requires_rust
@pytest.mark.parametrize("writer", [False, True])
def test_chat_settings_and_history_cross_engines(repo, monkeypatch, writer):
    with _engine(monkeypatch, writer):
        user = repo.create_local_user("sample", "hash", "user")
        assert repo.create_session("login", user, "csrf", "hash")
        chat = repo.create_chat(user, "Лист 🌿")
        repo.set_chat_layer(chat, "ner", False)
        state, version = repo.load_state(chat)
        item = Item("i", 0, "input", "Текст 🌿", "Метка", meta={"score": 0.125, "position": 2**80})
        repo.commit_chat(chat, state, version, [item])
        assert repo.save_undo(chat, codec.state_to_json(state), version + 1, "mask")
        assert repo.mark_reviewed(chat, "i", hashlib.sha256("Метка".encode()).hexdigest())
        job = repo.queue_risk(chat, "i", ("",))
        assert repo.set_item_risk_status(chat, "i", job, "running", ("queued",))
        assert repo.set_item_risk(chat, "i", job, "Метка", {"guesses": ["🌿"]})
        repo.save_manual_transfer(chat, "transfer", "abcdef", 1, state)
        repo.remember_request(chat, {7: "a", 3: "два 🌿"})
        assert repo.add_dictionary_many("always", ["Лист", "лист", "ООО"], EntityType.ORG,
                                        aliases={"Лист": ["Листик"]}) == 2
        repo.add_dictionary("never", "Слово ", aliases=("Другое",))
        repo.add_pattern("Второй", r"TEST-\d+", EntityType.TERM)
        repo.add_pattern("А", r"XYZ-\d+", EntityType.ORG)
        repo.set_policy(EntityType.TERM, Policy.BLOCK)
        provider = repo.add_provider(Provider("", "Модель", "openai", "https://example.test", "bearer",
                                              "test-token🌿", ("A", "B"), extra_body={"seed": 17}))
        repo.set_chat_provider(chat, provider, "A")
        key = repo.add_api_key(user, "Проверка", "opaque", "tail", "provider:" + provider, ("B",),
                               layers={"ner": True})
        repo.add_conversation("conversation", chat, key, "session")
        repo.add_ledger(chat, [LedgerEntry("conversation", "in", "d", "Текст", "Метка", counts={"TERM": 1})])
        receipt = repo.add_agent_receipt(chat, "conversation", {"blocks": ["d"], "id": "ignored"})
        repo.audit("restore", user, chat, source="chat", restored=3)
        example = repo.add_gold(user, "Текст 🌿", [], {"purpose": "tuning"}, source_item=(chat, "i", version + 1))

    def snapshot():
        transfer = repo.manual_transfer(chat)
        links = repo.gold_links(chat)
        model = repo.provider(provider)
        return (
            repo.user(user), repo.users(), repo.sessions(user), repo.chats(user), repo.load_state(chat), repo.items(chat),
            repo.item(chat, "i"), repo.item_risk(chat, "i"), repo.item_states(user), repo.undo_snapshot(chat),
            repo.chat_layers(chat), list(repo.last_request(chat).items()), repo.manual_digest(chat, "abcdef"),
            repo.manual_transfer_state(chat, transfer), repo.dictionary(), repo.settings(), repo.patterns(),
            model, model.binding(), model.allowed_models(("B",)), model.key_tail, repo.provider_usage(model),
            repo.providers(), repo.api_key(key), repo.api_keys(user), repo.api_keys(),
            repo.agent_receipts(chat), repo.agent_receipt(chat, receipt), repo.chat_conversations(chat),
            repo.agent_conversation_activity(user), repo.ledger_page(chat, 0, -1), repo.audit_events(),
            repo.ledger_get(chat, "conversation", "in", ["d"] * 2 + [str(i) for i in range(600)]),
            repo.ledger_wire(chat, "conversation", "in", ["d"]), repo.audit_sums("restore", ("source",), ("restored",)),
            repo.gold(), repo.gold_annotation(example), links, repo.gold_links_digest(links),
            repo.gold_item_revision(chat, "i", "Текст 🌿"),
            backup.verify_content(repo.conn, db.SCHEMA_VERSION, repo.global_key, {chat: repo._dek(chat)}),
        )

    with _engine(monkeypatch, False):
        reference = snapshot()
    with _engine(monkeypatch, True):
        assert snapshot() == reference


def test_identity_and_rotation_failures_are_atomic(repo):
    user = repo.create_local_user("sample", "hash", "admin")
    assert repo.create_session("occupied", user, "csrf", "hash")
    with pytest.raises(sqlite3.IntegrityError):
        repo.create_studio_session("issuer", "subject", "sample", "occupied", "csrf", "test-token")
    assert not repo.studio_access("issuer")
    assert [u.id for u in repo.users()] == [user]
    good = repo.create_chat(user, "Один")
    bad = repo.create_chat(user, "Два")
    master = repo.master
    before = repo.conn.execute("SELECT dek_wrapped FROM chats WHERE id = ?", (good,)).fetchone()[0]
    repo.conn.execute("UPDATE chats SET dek_wrapped = x'00' WHERE id = ?", (bad,))
    with pytest.raises(crypto.CryptoError):
        repo.rotate_master(bytes(reversed(range(32))))
    assert not repo.conn.in_transaction
    assert repo.master == master
    assert repo.conn.execute("SELECT dek_wrapped FROM chats WHERE id = ?", (good,)).fetchone()[0] == before
    assert repo.chat(good).title == "Один"
    with pytest.raises(crypto.CryptoError):
        repo.chat(bad)


def test_detaching_gold_keeps_partition_and_checks_revision(repo):
    user = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(user, "Образец")
    repo.add_item(chat, Item("i", 0, "input", "🌿", "🌿"))
    rev = repo.gold_item_revision(chat, "i", "🌿")
    example = repo.add_gold(user, "🌿", [], {"purpose": "control"}, source_item=(chat, "i", 0), shown=rev)
    with pytest.raises(StaleState):
        repo.add_gold(user, "🌿", [], source_item=(chat, "i", 0), shown=rev)
    with pytest.raises(StaleState):
        repo.remove_chat_rows(chat, gold=True, shown=repo.gold_links_digest({}))
    assert repo.chat_gold(chat) == [example]
    assert repo.remove_chat_rows(chat, gold=False, shown=repo.gold_links_digest(repo.gold_links(chat))) == 1
    assert not repo.gold_links(chat)
    assert repo.gold()[0].metadata == {"purpose": "control", "chat": None, "source": f"chat:{chat}"}
    with pytest.raises(ValueError, match="источника"):
        repo.add_gold(user, "другое", [], {"purpose": "tuning", "source": f"chat:{chat}"})


def test_gold_offsets_and_snapshot_refresh(repo, tmp_path, clock):
    user = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(user, "Пример")
    text = "🌿Текст"
    repo.add_item(chat, Item("i", 0, "input", text, text))
    origin = chat, "i", repo.chat_version(chat)
    span = {"type": "TERM", "entity": 1, "origin": "manual", "start": 1, "end": 6}
    for stop in (1, 7, 2**80):
        with pytest.raises(ValueError, match="границы текста"):
            repo.add_gold(user, text, [span | {"end": stop}], source_item=origin)
    assert repo.gold_overview()[0] == 0
    with closing(db.connect(tmp_path / "cleaner.db")) as other:
        writer = repository.Repository(other, repo.master, clock)
        writer.add_gold(user, text, [span], source_item=origin)
    count, matrix = repo.gold_overview()
    assert count == 1
    assert matrix is repo.gold_overview()[1]
    with pytest.raises(StaleState):
        repo.add_gold(user, text, [], source_item=(chat, "i", origin[2] + 1))


@requires_rust
def test_backup_stages_reflect_the_last_verified_boundary(repo, tmp_path):
    user = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(user, "Пример")
    repo.add_item(chat, Item("row-id", 0, "input", "Текст 🌿", None))
    verify = native.rust.storage.verify_backup
    version = db.SCHEMA_VERSION
    with closing(sqlite3.connect(tmp_path / "cleaner.db", isolation_level=None)) as conn:
        checks = {}
        assert verify(conn, repo.master, version, checks, False) == (version, 1, None)
        assert checks == {"integrity": True, "schema": True, "keys": True}
        checks = {}
        assert verify(conn, repo.master, version, checks, True)[2]["items.original"] == 1
        assert checks["structure"]
        checks = {}
        with pytest.raises(ValueError, match="версия схемы"):
            verify(conn, repo.master, version - 1, checks, True)
        assert checks == {"integrity": True}
        checks = {}
        with pytest.raises(crypto.CryptoError):
            verify(conn, bytes(32), version, checks, False)
        assert checks == {"integrity": True, "schema": True}
        conn.execute("UPDATE items SET original_enc = x'00'")
        assert verify(conn, repo.master, version, {}, False) == (version, 1, None)
        with pytest.raises(ValueError, match="items.original") as error:
            verify(conn, repo.master, version, {}, True)
        assert "row-id" not in str(error.value)
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("UPDATE items SET chat_id = 'missing'")
        checks = {}
        with pytest.raises(ValueError, match="целостности"):
            verify(conn, repo.master, version, checks, False)
        assert checks == {}
