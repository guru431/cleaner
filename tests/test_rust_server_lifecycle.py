"""Server state spanning requests, worker threads and the Python adapter."""
from ipaddress import IPv4Network
from types import SimpleNamespace

import pytest
from starlette.datastructures import FormData, Headers, UploadFile
from starlette.exceptions import HTTPException

from cleaner.native import rust
from cleaner.queueing import Budget, QueueFull
from cleaner.web.deps import MemoryBuffer
from cleaner.web.network_access import NetworkAccess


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
