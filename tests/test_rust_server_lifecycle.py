"""Server state spanning requests, worker threads and the Python adapter."""
from concurrent.futures import Future
from ipaddress import IPv4Network
from types import SimpleNamespace

import pytest
from starlette.datastructures import FormData, Headers, UploadFile
from starlette.exceptions import HTTPException

from cleaner.native import rust
from cleaner.queueing import Budget, QueueFull
from cleaner.web.deps import MemoryBuffer
from cleaner.web.drain import AgentExecutor
from cleaner.web.network_access import NetworkAccess


def test_agent_close_after_failed_stop_is_counted_until_the_read_is_cancelled(caplog):
    def stop():
        raise OSError("synthetic transport failed")

    def close():
        raise ValueError("synthetic private data")

    pending = Future()
    with AgentExecutor(1) as pool:
        reply = SimpleNamespace(close=close, stop=stop)
        with pytest.raises(OSError):
            rust.agent_disconnect(pool, reply, pending)
        assert pool.pending() == 1 and not caplog.records
        assert pending.cancel()
        assert pool.pending() == 0
    assert "kind=ValueError" in caplog.text and "synthetic" not in caplog.text


def test_update_gate_counts_only_admitted_requests_until_the_last_response(tmp_path):
    gate = rust.UpdateGate()
    access = SimpleNamespace(permits=lambda host: host == "192.0.2.1")
    state = SimpleNamespace(network_access=access)
    scope = {"client": ("192.0.2.1", 5001), "app": SimpleNamespace(state=state), "method": "GET", "path": "/chats"}
    budget = Budget()
    agents = SimpleNamespace(pending=lambda: 1)
    assert gate.enter(scope, None, False) == "admit"
    assert gate.enter(scope, None, True) == "busy"
    assert gate.enter(scope | {"path": "/static/app.js"}, None, True) == "static"
    assert gate.enter(scope | {"client": None}, None, True) == "forbidden"
    assert gate.enter(scope, tmp_path, False) == "busy"
    assert gate.enter(scope | {"path": "/login"}, tmp_path, False) == "admit"
    assert gate.count(budget, agents) == 3
    gate.leave()
    gate.leave()
    assert gate.count(budget, agents) == 1
    with pytest.raises(RuntimeError):
        gate.leave()


def test_drain_owner_holds_admission_while_idle_and_rejected_clients_cannot_reopen_it():
    gate = rust.UpdateGate()
    scope = {"app": SimpleNamespace(state=SimpleNamespace(network_access=None)), "method": "POST", "path": "/chats"}
    budget, agents = Budget(), SimpleNamespace(pending=lambda: 0)
    owner, second = object(), object()
    reservation = budget.reserve("user")
    assert gate.drain_report(owner, budget, agents) == (b"1\n", True, .25)
    reservation.release()
    assert gate.drain_report(owner, budget, agents) == (b"0\n", True, None)
    assert gate.drain_report(second, budget, agents) == (b"busy\n", False, None)
    gate.disconnect(second)
    assert gate.enter(scope, None, False) == "busy"
    gate.disconnect(owner)
    assert gate.enter(scope, None, False) == "admit"
    gate.leave()


def test_multipart_growth_is_charged_before_the_next_file_or_chunk():
    budget = Budget(user_bytes=64)
    state = SimpleNamespace(max_file_bytes=128, service=SimpleNamespace(max_text_chars=3),
                            jobs=SimpleNamespace(budget=budget))
    request = SimpleNamespace(app=SimpleNamespace(state=state), headers={"content-length": "1"})
    upload = rust.IncomingUpload(request, "user", 8, lambda text, **values: text.format(**values))
    try:
        upload.receive(b"a" * 8)
        upload.grow(2)
        assert budget.usage() == (2, 64)
        with pytest.raises(HTTPException) as error:
            upload.receive(b"x")
        assert error.value.status_code == 413
    finally:
        upload.close()
    assert budget.usage() == (0, 0)


def test_rejected_agent_body_releases_slot_and_disconnect_releases_bytes_only():
    budget = Budget()
    slots = rust.AgentSlots(1)
    state = SimpleNamespace(agent_slots=slots, jobs=SimpleNamespace(budget=budget))
    scope = {"client": ("192.0.2.1", 5001), "app": SimpleNamespace(state=state)}
    plan = (12, True, True)
    with pytest.raises(QueueFull):
        rust.begin_body(scope, plan, 10)
    assert slots.busy == 0 and budget.usage() == (0, 0)
    body = rust.begin_body(scope, plan, 12)
    body.receive({"type": "http.request", "body": b"abc", "more_body": True})
    assert slots.busy == 1 and budget.usage() == (0, 12)
    body.receive({"type": "http.disconnect"})
    assert body.complete and slots.busy == 1 and budget.usage() == (0, 0)
    assert rust.begin_body(scope, plan, 12) is None
    body.close()
    body.close()
    assert slots.busy == 0


def test_batch_failure_after_split_returns_every_reservation():
    def refuse(*_args):
        raise ValueError("unavailable")

    budget = Budget()
    ticket = budget.reserve("user", 128, count=2)
    buffers = [MemoryBuffer(b"a"), MemoryBuffer(b"b")]
    try:
        form = FormData([("file", UploadFile(file, filename="msg.txt", headers=Headers())) for file in buffers])
        with pytest.raises(ValueError, match="unavailable"):
            rust.UploadBudget("20", 32, 8, 24, 200).unpack(form, None, ticket, "size", refuse, MemoryBuffer)
        assert budget.usage() == (0, 0)
    finally:
        for file in buffers:
            file.close()
        ticket.release()


def test_form_keeps_only_strings_and_rejects_a_mismatched_non_ascii_token():
    form = FormData([("csrf", "🌿"), ("old", "one"), ("old", "two")])
    assert rust.form_strings(form, "🌿") == {"csrf": "🌿", "old": "two"}
    with pytest.raises(HTTPException) as error:
        rust.form_strings(form, "другой")
    assert error.value.status_code == 403


def test_network_profile_matches_previous_dotted_mask_and_revision():
    profile = "192.0.2.0/255.255.255.0 198.51.100.0/0.0.0.255"
    repo = SimpleNamespace(setting=lambda key: "192.0.2.0/24 198.51.100.0/25")
    access = NetworkAccess.load(repo, "192.0.2.1", profile)
    pool = (IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"))
    assert access.pool == pool
    assert access.revision == rust.token_hash(str((pool, access.allowed)))
    for invalid in ("192.0.2.1/24", "192.0.2.0/255.0.255.0", "192.0.2.0/+24"):
        with pytest.raises(ValueError):
            access.change("allow", invalid, "192.0.2.1")
