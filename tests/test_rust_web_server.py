"""Admission, ownership and streaming contracts at the PyO3 boundary."""
import json
from types import SimpleNamespace

import pytest

from cleaner.native import rust
from cleaner.queueing import Budget, QueueFull


def test_split_upload_keeps_quota_until_each_owner_releases():
    budget = Budget(jobs=3, bytes_=90, user_jobs=3, user_bytes=80)
    upload = budget.reserve("owner", 20)
    upload.grow(80, 3)
    with pytest.raises(QueueFull):
        upload.grow(81)
    with pytest.raises(ValueError):
        upload.split([30, 51])
    assert budget.usage() == (3, 80)
    first, second = upload.split([25, 45])
    upload.release()
    second.attached = True
    second.release_unused()
    first.release_unused()
    assert budget.usage() == (1, 45)
    second.release()
    second.release()
    assert budget.usage() == (0, 0)
    with pytest.raises(ValueError):
        first.grow(1)


def test_empty_requests_share_a_zero_byte_reservation_safely():
    budget = Budget()
    empty = [budget.reserve("address", 0, count=0) for _ in range(2)]
    other = budget.reserve("address", 8)
    other.release()
    for ticket in empty:
        ticket.release()
    assert budget.usage() == (0, 0)


def test_authorized_owner_still_needs_the_corresponding_key_scope():
    user = SimpleNamespace(id="owner")
    for mode, visible in [
        (None, {"chat", "agent"}),
        ("client", {"client"}),
        ("isolated", {"isolated:alpha"}),
    ]:
        caller = SimpleNamespace(user=user, key=SimpleNamespace(id="alpha", upstream=mode))
        for kind in ("chat", "agent", "client", "isolated:alpha", "isolated:beta", "studio_manual"):
            chat = SimpleNamespace(kind=kind, user_id=user.id)
            assert rust.api_chat_allowed(chat, caller, False) == (kind in visible)
            chat.user_id = "another"
            assert not rust.api_chat_allowed(chat, caller, True)
            assert not rust.web_chat_allowed(chat, user.id, True)


def test_receipt_stream_keeps_unicode_offsets_and_never_releases_a_failed_answer():
    item = SimpleNamespace(kind="answer", source="api", status="queued")
    events = rust.AnswerEvents(item, True, 10.0, 2.0)
    assert not events.should_poll(11.9) and events.should_poll(12.0)
    assert events.queued("running", False, 12.0) is None
    parts = []

    def feed(suffix):
        parts.append(suffix)
        return "".join(parts).replace("<EMAIL_1>", "a@example.org")

    restore = SimpleNamespace(feed=feed)
    events.push("🌿 текст ", restore)
    frame = events.push("🌿 текст <EMAIL_1>", restore)
    assert parts == ["🌿 текст ", "<EMAIL_1>"]
    assert json.loads(frame.split("data: ")[1])["text"] == "🌿 текст a@example.org"
    failed = json.loads(events.failed("ошибка").split("data: ")[1])
    assert failed == {"status": "failed", "error": "ошибка", "raw": "", "text": "", "counters": {}}


def test_mixed_pem_does_not_publish_an_unterminated_section():
    sample = b"-----BEGIN CERTIFICATE-----\r\nYWJj\r\n-----END CERTIFICATE-----"
    malformed = b"-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE " + b"KEY-----\nZmFrZQ==\n"
    assert rust.public_certificates(malformed + sample) == sample + b"\n"
    assert not rust.public_certificates(malformed + b"-----END CERTIFICATE-----\n")
