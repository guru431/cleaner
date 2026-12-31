"""Server contracts and compatibility with stored data. All payloads are synthetic."""
from ipaddress import IPv4Network
import json
import sqlite3

import pytest

from cleaner import integration, service
from cleaner.core import pipeline
from cleaner.core.types import ChatRule, EntityType
from cleaner.storage import codec, crypto
from cleaner.storage.repo import Item
from cleaner.web import network_access


def test_failed_batch_rolls_back_state_and_items(repo):
    owner = repo.create_user("test", "hash", "user")
    chat = repo.create_chat(owner, "Пример")
    state, version = repo.load_state(chat)
    state.rules.append(ChatRule("mask", "Север", EntityType.TERM))
    item = Item("synthetic", 0, "input", "Север", "<TERM_1>")
    with pytest.raises(sqlite3.IntegrityError):
        repo.commit_chat(chat, state, version, iter([item, item]))
    previous, current = repo.load_state(chat)
    assert previous.rules == [] and current == version and not repo.items(chat)
    repo.commit_chat(chat, state, version, [item])
    assert repo.item(chat, item.id).seq == 1


def test_chat_state_bytes_and_legacy_rules(state, settings):
    state.rules.append(ChatRule("mask", "Север", EntityType.TERM))
    pipeline.sanitize(state, "Север, письменный ответ sample@example.org с узла строчка.example", settings)
    state.surrogate_held["<TERM_1>"] = (EntityType.PHONE, EntityType.EMAIL)
    state.person_splits["x"] = {"3:4": "3", "0:1": "1"}
    raw = codec.state_to_json(state)
    assert codec.state_from_json(raw) == state
    legacy = json.loads(raw)
    legacy.pop("surrogate_held")
    legacy["rules"] = [legacy["rules"][0][:3]]
    recovered = codec.state_from_json(json.dumps(legacy).encode())
    assert recovered.surrogate_held == dict.fromkeys(state.surrogates)
    assert recovered.rules == state.rules
    for value in ("bad!", 1, None):
        legacy["net_key"] = value
        with pytest.raises(ValueError, match="Повреждено"):
            codec.state_from_json(json.dumps(legacy).encode())


def test_studio_receipt_identity_and_existing_manual_receipt():
    key = bytes(range(32))
    payload = {"key": "ck", "expires": 123.25, "messages": [{"role": "user", "content": "Проверка 🔏"}],
               "cached": [[{"type": EntityType.ORG, "score": 0.8, "validated": False}]]}
    encoded = integration._receipt(key, "test", payload)
    content, digest = crypto.open_receipt(key, encoded, "request:test")
    assert json.loads(content) == payload
    assert crypto.open_receipt(key, encoded, "request:test") == (content, digest)
    old_manual = "Q0xSVE9LMgBcVHXWiSzCXMSpF9KczyQh2jB9E5X3o4sDoDZTjHjEqKIfIKdN"
    assert crypto.open_receipt(key, old_manual, "manual:test")[0] == b'["abc",1]'
    for wrong in ("manual:test", "request:another-chat"):
        with pytest.raises(ValueError):
            crypto.open_receipt(key, encoded, wrong)


def test_history_and_confirmation_digest_use_the_filtered_messages(state, settings):
    from cleaner.core.pipeline import OutMessage, OutgoingContext
    from types import SimpleNamespace

    history = [
        Item("1", 1, "input", "🌿\n\t", "x", [{"start": 0, "end": 1}]),
        Item("2", 2, "answer", "Пример", None, source="local"),
        Item("3", 3, "answer", "Обрыв", "", meta={"aborted": True}),
        Item("4", 4, "input", "порядок", "", source="instruction"),
        Item("5", 5, "answer", "ответ", "правка", meta={"restored_edited": True}),
        Item("6", 6, "input", "вопрос", "вопрос"),
    ]

    def run():
        api = SimpleNamespace(_enabled=lambda _: {})
        turns = service.ChatService._turns(api, "c", history, frozenset({1}))
        local = service.ChatService._local_messages(state, settings, history)
        messages = tuple(OutMessage(t.role, t.text) for t in turns[0])
        digest = OutgoingContext("c", "p", 'm"\0', "🌿\n\t", messages, "\r\b\f").digest()
        return turns, local, service._in_request(history), digest

    turns, local, included, digest = run()
    assert "вопрос" in [turn.text for turn in turns[0]]
    assert "Обрыв" not in repr(local)
    assert included and len(digest) == 64


def test_unions_exclusions_and_peer_checks():
    pool = (IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"))

    def run():
        access = network_access.NetworkAccess("192.0.2.1", pool, pool)
        for action, net in (("revoke", "192.0.2.16/28"), ("revoke", "198.51.100.8"), ("allow", "192.0.2.20/30")):
            access = access.change(action, net, "192.0.2.1")
        return access.allowed, access.blocked, [access.permits(f"192.0.2.{i}") for i in range(256)]

    allowed, blocked, peers = run()
    assert allowed and blocked
    assert peers[1] and not peers[16] and peers[20] and not peers[31] and peers[32]
