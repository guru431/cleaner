"""Synthetic cross-version and transaction tests for the chat service."""
import hashlib
import json

import pytest

from cleaner import settings_impact
from cleaner.core.types import EntityType, Policy
from cleaner.native import rust
from cleaner.service import ChatService, EditRefused, LiveAnswer
from cleaner.storage import crypto


def test_manual_receipts_accept_the_old_shape_only_in_the_right_chat(repo):
    owner = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(owner, "Пример")
    service = ChatService(repo)
    key = repo.chat_secret(chat)
    receipt = crypto.seal_receipt(key, b'["first", 7]', f"manual:{chat}")
    assert service.manual_snapshot(chat, receipt) == ("first", 7)
    for context in ("request", "manual:other"):
        wrong = crypto.seal_receipt(key, b'["first", 7]', context)
        with pytest.raises(EditRefused):
            service.manual_snapshot(chat, wrong)
    service.add_input(chat, owner, "Укажите адрес test@example.org")
    card = service.view(chat).items[0].item
    saved = service.remember_card(chat, card.id, hashlib.sha256(card.sanitized.encode()).hexdigest())
    raw, _ = crypto.open_receipt(key, saved, f"manual:{chat}")
    assert json.loads(raw) == ["", 1]


def test_bounded_stream_counts_unicode_scalars_and_stops_before_another_read():
    live = LiveAnswer()
    stopped = []
    live.on_open(lambda: stopped.append(live.text()))

    def chunks():
        yield "Я😀"
        yield "ё🏔Δ"
        pytest.fail("reader advanced after reaching the character limit")

    error, aborted = rust.read_answer(live, chunks(), 4, {}, None)
    assert stopped == ["Я😀ё🏔"] and live.size() == 4 and live.cancel.is_set()
    assert "длиннее 4" in error and not aborted


def test_settings_undo_failure_rolls_back_policy_and_preserves_receipt(repo, monkeypatch):
    user = repo.create_user("owner", "hash", "admin")
    current = settings_impact.snapshot(repo)
    operation = {"kind": "policies", "policies": {"EMAIL": "block"}}
    receipt = settings_impact.preview(repo, user, operation)["receipt"]
    save = repo.set_setting

    def reject_undo(name, value):
        if name == settings_impact._UNDO:
            raise RuntimeError("no space")
        return save(name, value)

    with monkeypatch.context() as patch:
        patch.setattr(repo, "set_setting", reject_undo)
        with pytest.raises(RuntimeError, match="no space"):
            settings_impact.apply(repo, user, receipt)
    assert settings_impact.snapshot(repo) == current
    assert repo.audit_events("policy_changed") == []
    settings_impact.apply(repo, user, receipt)
    assert repo.policies()[EntityType.EMAIL] is Policy.BLOCK
    assert len(repo.audit_events("policy_changed")) == 1
