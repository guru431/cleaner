"""Server contracts shared by both engines. All payloads are synthetic."""
from ipaddress import IPv4Network
import json
import random
import sqlite3

import pytest

from cleaner import integration, native, service
from cleaner.core import pipeline
from cleaner.core.types import ChatRule, EntityType
from cleaner.eval import metrics
from cleaner.ingest import extract
from cleaner.storage import codec, crypto
from cleaner.storage.repo import Item
from cleaner.web import network_access, render


requires_rust = pytest.mark.skipif(native.rust is None, reason="CLEANER_CORE=rust")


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


@requires_rust
def test_chat_state_bytes_and_legacy_rules(state, settings, monkeypatch):
    state.rules.append(ChatRule("mask", "Север", EntityType.TERM))
    pipeline.sanitize(state, "Север, письменный ответ sample@example.org с узла строчка.example", settings)
    state.surrogate_held["<TERM_1>"] = (EntityType.PHONE, EntityType.EMAIL)
    state.person_splits["x"] = {"3:4": "3", "0:1": "1"}
    raw = codec.state_to_json(state)
    with monkeypatch.context() as patch:
        patch.setattr(codec, "rust", None)
        assert codec.state_to_json(state) == raw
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


@requires_rust
def test_studio_and_manual_receipts_open_across_engines(monkeypatch):
    key = bytes(range(32))
    payload = {"key": "ck", "expires": 123.25, "messages": [{"role": "user", "content": "Проверка 🔏"}],
               "cached": [[{"type": EntityType.ORG, "score": 0.8, "validated": False}]]}
    encoded = integration._receipt(key, "test", payload)
    content, digest = crypto.open_receipt(key, encoded, "request:test")
    assert json.loads(content) == payload
    with monkeypatch.context() as patch:
        patch.setattr(integration, "rust", None)
        patch.setattr(crypto, "rust", None)
        assert crypto.open_receipt(key, encoded, "request:test") == (content, digest)
        previous = integration._receipt(key, "test", payload)
        old_manual = crypto.seal_receipt(key, b'["abc",1]', "manual:test")
        previous_content, previous_digest = crypto.open_receipt(key, previous, "request:test")
    assert previous_content == content
    assert crypto.open_receipt(key, previous, "request:test") == (content, previous_digest)
    assert crypto.open_receipt(key, old_manual, "manual:test")[0] == b'["abc",1]'
    for wrong in ("manual:test", "request:another-chat"):
        with pytest.raises(ValueError):
            crypto.open_receipt(key, encoded, wrong)


@requires_rust
def test_history_and_confirmation_digest_match_reference(monkeypatch, state, settings):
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

    actual = run()
    monkeypatch.setattr(pipeline, "rust", None)
    monkeypatch.setattr(service, "rust", None)
    assert actual == run()


@requires_rust
def test_unions_exclusions_and_peer_checks(monkeypatch):
    pool = (IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"))

    def run():
        access = network_access.NetworkAccess("192.0.2.1", pool, pool)
        for action, net in (("revoke", "192.0.2.16/28"), ("revoke", "198.51.100.8"), ("allow", "192.0.2.20/30")):
            access = access.change(action, net, "192.0.2.1")
        return access.allowed, access.blocked, [access.permits(f"192.0.2.{i}") for i in range(256)]

    actual = run()
    monkeypatch.setattr(network_access, "rust", None)
    assert actual == run()


@requires_rust
def test_review_and_scoring_overlaps(monkeypatch):
    rng = random.Random(1729)
    text = "v2.4 <🌟> 'Север' 9800 & ϵ " * 4
    kinds = [EntityType.ORG, EntityType.HOST]
    for _ in range(20):
        def sample():
            return [(*sorted(rng.sample(range(len(text)), 2)), rng.choice(kinds)) for _ in range(18)]

        predicted = sample()
        gold = tuple(metrics.GoldSpan(a, b, t, i // 2) for i, (a, b, t) in enumerate(sample()))
        marks = [(a, b, {"class": "leak" if i % 4 == 0 else "other", "title": '"><🌟>&'})
                 for i, (a, b, _) in enumerate(predicted)]

        def run():
            return render.highlight(text, marks), metrics.evaluate([metrics.Example(text, gold)], lambda _: predicted)

        actual = run()
        with monkeypatch.context() as patch:
            patch.setattr(render, "rust", None)
            patch.setattr(metrics, "rust", None)
            assert run() == actual


@requires_rust
def test_combining_ocr_layers_matches_reference(monkeypatch):
    rng = random.Random(42)
    values = ["Север 12,5", "Север 125", "**СЕВЕР** 125", "Размер 55", "5", "№", "a a", "a", "", "Не a", "Два\nслова"]
    for _ in range(50):
        ocr = "\n".join(rng.choices(values, k=8))
        layer = "\n".join(rng.choices(values, k=10))
        actual = extract._merge(ocr, layer), extract._numeric_conflicts(ocr, layer)
        with monkeypatch.context() as patch:
            patch.setattr(extract, "rust", None)
            assert actual == (extract._merge(ocr, layer), extract._numeric_conflicts(ocr, layer))
