import gzip
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace

import httpx
import pytest

from cleaner.agent_service import AgentService
from cleaner.config import Config, check_transport
from cleaner.core.detect.ner_models import GlinerTagger
from cleaner.core.pipeline import Layers, sanitize
from cleaner.core.types import ChatState, EntityType as T, Policy, Settings, Span
from cleaner.egress.forward import reach
from cleaner.egress.streaming import ResponseLimit, bounded_lines
from cleaner.ingest import extract, textfiles
from cleaner.service import ChatService, EditRefused
from cleaner.storage.db import transaction
from cleaner.web.routes_agent import _inflate


@pytest.mark.parametrize("second", [[], [Span(12, 17, T.TERM, "llm")], [Span(0, 11, T.SECRET, "llm")]])
def test_model_reclassification_preserves_ner_coverage_and_policy(second):
    text = "sunflower77 other"
    first = Span(0, 11, T.PERSON, "ner")
    settings = Settings(policies={T.PERSON: Policy.BLOCK, T.TERM: Policy.MASK, T.SECRET: Policy.HIDE})

    def find(original, shown, state):
        assert shown == original
        return second

    layer = Layers(ner=SimpleNamespace(detect=lambda *args: [first]), llm=SimpleNamespace(find=find))
    result = sanitize(ChatState("chat", bytes(32)), text, settings, layer, detectors=())
    assert "sunflower77" not in result.sanitized
    assert first in result.model_spans and result.blocked
    replay = sanitize(ChatState("chat", bytes(32)), text, settings, Layers(cached=tuple(result.model_spans)), detectors=())
    assert replay.sanitized == result.sanitized and replay.blocked


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "::%example", "::ffff:0.0.0.0"])
def test_listener_rejects_wildcards_even_with_tls(host):
    with pytest.raises(ValueError):
        check_transport(Config(host=host, tls_cert="cert", tls_key="key"))
    check_transport(Config(host="fd12::2", tls_cert="cert", tls_key="key"))


def test_deleted_chat_state_cannot_return_to_agent_cache(repo, clock):
    user = repo.create_user("test", "hash", "user")
    chat_id = repo.create_chat(user, "test")
    service = AgentService(repo, None, clock)
    state, version = service._load(chat_id)
    service._remember(chat_id, version, state)
    assert chat_id in service._states
    repo.delete_chat(chat_id)
    service._remember(chat_id, version, state)
    service._remember(chat_id, version + 1, state)
    assert chat_id not in service._states


def test_agent_lock_is_shared_while_in_use_and_released_afterward(repo, clock):
    service = AgentService(repo, None, clock)
    held = service._lock("shared")
    with held:
        assert service._lock("shared") is held
        assert not held.acquire(blocking=False)
    del held
    for i in range(50):
        with service._lock(str(i)):
            assert len(service._locks) == 1
    assert not service._locks


def test_gliner_windows_cover_compact_text_and_preserve_offsets():
    text = '{"values":[' + ','.join(f'"piece{index}"' for index in range(2400)) + '],"person":"Example Person"}'
    seen = []

    def tokens(value):
        return ((m.group(), *m.span()) for m in re.finditer(r"\w+|[^\w\s]", value))

    def predict(window, labels, threshold):
        assert sum(1 for _ in tokens(window)) <= 100
        seen.append(window)
        if (start := window.find("Example Person")) >= 0:
            return [{"start": start, "end": start + len("Example Person"), "label": "name", "score": .99}]
        return []

    tagger = object.__new__(GlinerTagger)
    tagger._model = SimpleNamespace(config=SimpleNamespace(max_len=100),
                                    data_processor=SimpleNamespace(words_splitter=tokens),
                                    inference=lambda batch, labels, threshold, batch_size: [
                                        predict(window, labels, threshold) for window in batch])
    assert [text[found.start:found.end] for found in tagger.tag(text)] == ["Example Person"]
    assert seen and "Example Person" in seen[-1]
    consumed = 0
    for window in seen:
        start = text.find(window, max(consumed - len(window) + 1, 0), consumed + len(window))
        assert start != -1 and start <= consumed
        consumed = start + len(window)
    assert consumed == len(text)


@pytest.mark.parametrize("endpoint", ["one", "list"])
def test_chat_titles_and_keys_come_from_the_same_read(repo, monkeypatch, endpoint):
    user = repo.create_user("test", "hash", "user")
    chat_id = repo.create_chat(user, "Available title")
    method = "_one" if endpoint == "one" else "_all"
    query = getattr(repo, method)

    def after_read(sql, *args):
        rows = query(sql, *args)
        if "title_enc" in sql:
            repo.delete_chat(chat_id)
        return rows

    monkeypatch.setattr(repo, method, after_read)
    chats = [repo.chat(chat_id)] if endpoint == "one" else repo.chats(user)
    assert [chat.title for chat in chats] == ["Available title"]
    assert repo.chat(chat_id) is None


def test_failed_commit_releases_connection_for_the_next_transaction():
    with sqlite3.connect(":memory:", isolation_level=None) as conn:
        conn.executescript(
            "PRAGMA foreign_keys=ON; CREATE TABLE parent(id INTEGER PRIMARY KEY); "
            "CREATE TABLE child(ref REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);"
        )
        with pytest.raises(sqlite3.IntegrityError):
            with transaction(conn):
                conn.execute("INSERT INTO child VALUES (1)")
        assert not conn.in_transaction
        with transaction(conn):
            conn.execute("INSERT INTO parent VALUES (2)")
            conn.execute("INSERT INTO child VALUES (2)")
        assert conn.execute("SELECT ref FROM child").fetchall() == [(2,)]


@pytest.mark.parametrize("stale", [False, True])
def test_clearing_an_old_undo_snapshot_preserves_a_new_edit(repo, monkeypatch, stale):
    user = repo.create_user("test", "hash", "user")
    chat_id = repo.create_chat(user, "test")
    service = ChatService(repo)
    item = service.add_input(chat_id, user, "alpha beta")
    service.mask_value(chat_id, user, item.id, "alpha", T.TERM)
    if stale:
        # Mimic a snapshot from a database created before commit_chat cleared obsolete undo.
        repo.conn.execute("UPDATE chats SET version = version + 1 WHERE id = ?", (chat_id,))
    clear = repo.clear_undo

    def concurrent_edit(chat, version):
        service.mask_value(chat_id, user, item.id, "beta", T.TERM)
        clear(chat, version)

    monkeypatch.setattr(repo, "clear_undo", concurrent_edit)
    if stale:
        with pytest.raises(EditRefused):
            service.undo(chat_id, user)
    else:
        service.undo(chat_id, user)
    assert repo.undo_action(chat_id) == ("mask", repo.chat_version(chat_id))


def test_provider_reach_closes_response_without_reading_it():
    class HeadersOnly(httpx.SyncByteStream):
        closed = False

        def __iter__(self):
            pytest.fail("the reachability check only needs headers")

        def close(self):
            self.closed = True

    body = HeadersOnly()
    transport = httpx.MockTransport(lambda req: httpx.Response(403, stream=body))
    assert reach("https://provider.example", transport=transport) == 403
    assert body.closed


def test_gzip_members_are_read_as_one_document():
    assert _inflate(gzip.compress(b'{"question":') + gzip.compress(b'"Example"}'), "gzip") == b'{"question":"Example"}'


@pytest.mark.parametrize("chunks", [[b"alpha\r\n"], [b"alpha\r", b"\n"], [b"alpha", b"\r", b"\n"], [b"alpha\r"]])
def test_sse_crlf_does_not_count_against_line_length(chunks):
    assert list(bounded_lines(chunks, event_bytes=5)) == ["alpha"]
    with pytest.raises(ResponseLimit):
        list(bounded_lines(chunks, event_bytes=4))


@pytest.mark.parametrize("value", ["FTP Я", "Я"])
def test_decoder_preserves_the_final_letter_in_cp1251(value):
    assert textfiles.decode(value.encode("cp1251")) == value


def test_pdf_merge_preserves_a_label_that_only_matches_part_of_a_word():
    assert extract._merge("Remark approved", "Mark") == "Remark approved\n\nMark"
    assert extract._merge("Remark approved", "approved") == "Remark approved"


def test_pdf_estimation_serializes_native_calls(monkeypatch):
    import pypdfium2
    from docling.utils.locks import pypdfium2_lock

    calls = []

    class Pages:
        def __init__(self, _data):
            assert pypdfium2_lock.locked()
            calls.append("open")

        def __len__(self):
            assert pypdfium2_lock.locked()
            return 0

        def close(self):
            assert pypdfium2_lock.locked()
            calls.append("close")

    monkeypatch.setattr(pypdfium2, "PdfDocument", Pages)
    checking = Event()
    started = Event()

    def verify():
        started.set()
        extract.estimate_pdf(b"synthetic pdf")
        checking.set()

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pypdfium2_lock:
            future = pool.submit(verify)
            assert started.wait(1)
            assert not checking.is_set()
        future.result(timeout=2)
    assert calls == ["open", "close"]
