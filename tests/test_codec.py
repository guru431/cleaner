import json
import weakref
from copy import deepcopy
from dataclasses import fields

import pytest

from cleaner.core.pipeline import sanitize
from cleaner.core.types import ChatRule, ChatState, Settings
from cleaner.core.types import EntityType as T
from cleaner.storage import codec


def test_every_field_of_the_chat_state_is_stored():
    """Потеря issued или счётчиков выдала бы известным сущностям другие замены."""
    assert set(codec.FIELDS) == {f.name for f in fields(ChatState) if f.metadata.get("persistent", True)}
    state = ChatState(chat_id="c", net_key=bytes(32))
    assert set(json.loads(codec.state_to_json(state))) == set(codec.FIELDS)


def test_cache_lifetime_is_shared_by_snapshots_and_is_not_stored(state):
    from dataclasses import replace
    from cleaner.core.cache import invalidate_chat, lease_of

    lease = lease_of(state)
    snapshot = replace(state)
    invalidate_chat(state.chat_id)
    assert state.cache_lease is snapshot.cache_lease is lease and not lease.active
    raw = codec.state_to_json(state)
    assert "cache_lease" not in json.loads(raw)
    restored = codec.state_from_json(raw)
    assert restored.cache_lease is not lease and restored.cache_lease.active


def test_deletion_before_first_cache_lookup_also_invalidates_live_snapshots(state):
    from cleaner.core.cache import invalidate_chat, lease_of

    snapshot = codec.state_from_json(codec.state_to_json(state))
    invalidate_chat(state.chat_id)
    assert not lease_of(state).active
    assert not lease_of(snapshot).active


def test_chat_lease_does_not_outlive_its_snapshots():
    from cleaner.core.cache import invalidate_chat

    chat = ChatState("lease-lifetime", bytes(32))
    snapshot = deepcopy(chat)
    lease = weakref.ref(chat.cache_lease)
    assert lease() is snapshot.cache_lease
    invalidate_chat(chat.chat_id)
    new = ChatState(chat.chat_id, bytes(32))
    assert not lease().active and new.cache_lease.active
    del chat, snapshot
    assert lease() is None
    current = weakref.ref(new.cache_lease)
    del new
    assert current() is None


def test_state_after_sanitizing_survives_the_round_trip(state):
    state.rules.append(ChatRule("mask", "Заря", T.TERM))
    state.rules.append(ChatRule("unmask", "a@x.example"))
    state.rules.append(ChatRule("mask", "Иванову Ивану", T.PERSON))
    state.rules.append(ChatRule("mask", "corp", T.TERM, "strict"))
    state.foreign_labels.add("<PERSON_9>")
    text = (
        "Заря: <PERSON_9>, CONTOSO\\ivanov, srv-dc01.corp.contoso.ru, 10.1.2.5, 2a00:1450:4010::65, "
        "MAC 00:1A:2B:3C:4D:5E, S-1-5-21-1-2-3-500, пароль: Qwerty123!, Иванову Ивану"
    )
    sanitize(state, text, Settings())
    assert codec.state_from_json(codec.state_to_json(state)) == state


def test_issued_values_must_be_replacement_strings(state):
    data = json.loads(codec.state_to_json(state))
    data["issued"] = {"test|dns": 12}
    with pytest.raises(ValueError, match="Повреждено состояние чата"):
        codec.state_from_json(json.dumps(data).encode())


def test_written_mode_is_stored_and_old_records_read_as_ordinary(state):
    state.written = True
    assert codec.state_from_json(codec.state_to_json(state)).written is True
    data = json.loads(codec.state_to_json(state))
    del data["written"]         # запись чата до плана 5Б
    assert codec.state_from_json(json.dumps(data).encode("utf-8")).written is False


def test_rules_stored_without_bounds_are_read_as_rules_searched_anywhere(state):
    """Правило до 15.10.2026 хранилось тройкой: чат читается без миграции, правило ищется, как искалось."""
    state.rules += [ChatRule("mask", "Заря", T.TERM), ChatRule("unmask", "a@x.example")]
    data = json.loads(codec.state_to_json(state))
    data["rules"] = [rule[:3] for rule in data["rules"]]
    restored = codec.state_from_json(json.dumps(data).encode("utf-8"))
    assert restored.rules == state.rules and [rule.bounds for rule in restored.rules] == ["none", "none"]


def test_agent_snapshot_detaches_changed_entities_and_preserves_wire_format(state, settings):
    from cleaner.agent_service import _snapshot
    state.written = True
    sanitize(state, "a@example.org b@example.org", settings)
    current = _snapshot(state)
    sanitize(current, "a@example.org", settings)
    key = current.surrogates["<EMAIL_1>"].entity_id
    assert current.entities[key] is not state.entities[key]
    current.entities[key].forms.append("changed")
    assert "changed" not in state.entities[key].forms
    data = json.loads(codec.state_to_json(current))
    assert data["surrogates"]["<EMAIL_1>"] == [key, None, "label"]
    assert data["entities"][0]["type"] == "EMAIL"
    assert codec.state_from_json(codec.state_to_json(current)) == current
