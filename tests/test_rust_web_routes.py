"""Contracts between authenticated web routes and their native handlers."""
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from cleaner.core.types import EntityType
from cleaner.native import rust
from cleaner.storage.repo import DictionaryRow


def test_only_one_parallel_request_can_redeem_a_key_ticket(clock):
    store = rust.IssuedKeys(clock, bytes(range(32)))
    ticket = store.put("session", "key", "synthetic", user_id="account")
    with ThreadPoolExecutor(max_workers=4) as readers:
        results = list(readers.map(lambda _: store.take("session", ticket), range(8)))
    assert results.count(("key", "synthetic")) == 1
    assert results.count(None) == 7


def test_send_keeps_later_exclusions_and_local_consent_separate():
    calls = []

    def send(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(id="answer")

    state = SimpleNamespace(service=SimpleNamespace(send=send, ask_local=send),
                            repo=SimpleNamespace(excluded_seqs=lambda chat: frozenset({3})))
    form = {"shown": "1,2", "in-1": "yes", "exclude": "2", "digest": "displayed", "selection": "local"}
    rust.send_message(state, "chat", "owner", form, False)
    rust.send_message(state, "chat", "owner", form, True)
    with pytest.raises(HTTPException) as error:
        rust.send_message(state, "chat", "owner", form | {"in-2": "yes"}, False)
    assert error.value.status_code == 400
    assert calls == [
        (("chat", "owner", "displayed", frozenset({2, 3})), {}),
        (("chat", "owner", "local"), {"confirm_originals": False}),
    ]


def test_search_text_and_focus_do_not_enter_a_dictionary_link():
    row = DictionaryRow("focus", "always", EntityType.ORG, "Мёд", (), "")
    repo = SimpleNamespace(dictionary=lambda: [row])
    fields = ("always", "ORG", "1", " мед ", "focus")
    page = rust.dictionary_view(repo, fields)
    assert page["rows"] == [row] and page["by_list"]["never"] == 0
    assert page["query"](2) == "?list=always&type=ORG&page=2"
    assert rust.dictionary_search_target({"q": "мед"}) is None
    assert rust.dictionary_search_target({"q": " ", "page": "１２"}) == "/settings/dictionary"


def test_audit_dates_use_local_midnight_with_exclusive_end():
    selected = []

    def events(*args, **kwargs):
        selected.append((args, kwargs))
        return []

    repo = SimpleNamespace(audit_events=events, audit_count=lambda *args: 0, users=lambda: [])
    state = SimpleNamespace(tz=timezone(timedelta(hours=3, minutes=30)), repo=repo)
    filters = ("login", "", "2026-12-31", "2027-01-01")
    rust.audit_page(state, filters, "+2", 500)
    assert selected == [(("login", None, "2026-12-30T20:30:00+00:00", "2027-01-01T20:30:00+00:00"),
                         {"limit": 500, "offset": 0})]
    with pytest.raises(HTTPException) as error:
        rust.audit_page(state, ("", "", "", "9999-12-31"), "0", 500)
    assert error.value.status_code == 400


def test_measurement_cancellation_cannot_fail_a_later_job():
    cancellations = []

    def submit(*args, cancelled, **kwargs):
        cancellations.append(cancelled)

    repo = SimpleNamespace(gold=lambda: [object()], layer_defaults=lambda: {"llm": False})
    pool = SimpleNamespace(budget=SimpleNamespace(reserve=lambda actor: object()), submit_reserved=submit)
    state = SimpleNamespace(engines=object(), repo=repo, measure={"status": "idle"}, measures=pool)
    runner = SimpleNamespace(valid_annotation=lambda row: True)
    args = SimpleNamespace(state=state), "admin", runner, threading.Lock()
    rust.queue_gold(*args)
    first = state.measure
    rust.queue_gold(*args)
    assert len(cancellations) == 1
    first["status"] = "done"
    rust.queue_gold(*args)
    cancellations[0]("stale callback")
    assert state.measure["status"] == "queued" and first["status"] == "failed"
    cancellations[1]("cancelled")
    assert state.measure["status"] == "failed"
