"""ChatState ядра ↔ JSON: состояние чата хранится целиком (раздел 4 спецификации)."""
from __future__ import annotations

import base64
import json

from pydantic_core import to_json

from cleaner.core.types import ChatRule, ChatState, Entity, EntityType, Surrogate
from cleaner.native import rust

# Список сверяется с полями ChatState тестом: новое поле без сериализации — красный тест.
FIELDS = (
    "chat_id", "net_key", "label_style", "entities", "surrogates", "issued", "rules",
    "key_alias", "reserved_names", "foreign_labels", "counters", "net6", "written", "surrogate_held", "person_splits",
)


def state_to_json(state: ChatState) -> bytes:
    if rust is not None:
        return rust.state_to_json(state)
    data = {
        "chat_id": state.chat_id,
        "net_key": base64.b64encode(state.net_key).decode("ascii"),
        "label_style": state.label_style,
        # Entity is a JSON object and the immutable Surrogate tuple is a three-element array.
        "entities": list(state.entities.values()),
        "surrogates": state.surrogates,
        "issued": state.issued,
        "rules": [[r.action, r.value, r.type.value if r.type else None, r.bounds] for r in state.rules],
        "key_alias": state.key_alias,
        "reserved_names": sorted(state.reserved_names),
        "foreign_labels": sorted(state.foreign_labels),
        "counters": state.counters,
        "net6": state.net6,
        "written": state.written,
        "surrogate_held": state.surrogate_held,
        "person_splits": state.person_splits,
    }
    # Encode directly to UTF-8. Large conversations otherwise allocate a second copy of the full JSON.
    return to_json(data)


def state_from_json(raw: bytes) -> ChatState:
    try:
        if rust is not None:
            return ChatState(**rust.state_from_json(raw, EntityType, Entity, Surrogate, ChatRule))
        return _state_from_json(raw)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        raise ValueError("Повреждено состояние чата: неверный формат данных") from None


def _state_from_json(raw: bytes) -> ChatState:
    data = json.loads(raw.decode("utf-8"))
    rules = []
    for row in data["rules"]:
        if not isinstance(row, list) or len(row) not in (3, 4):
            raise ValueError("invalid rule")
        action, value, type_ = row[:3]
        bounds = row[3] if len(row) == 4 else "none"
        if action not in ("mask", "unmask") or not isinstance(value, str) or bounds not in ("none", "letters", "strict"):
            raise ValueError("invalid rule")
        rules.append(ChatRule(action, value, EntityType(type_) if type_ else None, bounds))
    # json.loads already owns these containers exclusively. Reuse the lists and dicts so opening a
    # large conversation does not build two full sets of forms before the first response chunk.
    entities = {}
    for row in data.pop("entities"):
        forms, parts, words = row["forms"], row.get("parts", {}), row.get("words", [])
        if not isinstance(forms, list) or not isinstance(parts, dict) or not isinstance(words, list):
            raise ValueError("invalid entity")
        entity = Entity(row["id"], EntityType(row["type"]), row["number"], row["key"], row["restore_value"],
                        row["origin"], forms, parts, words, int(row.get("restore_rank", 0)))
        entities[entity.id] = entity
    held = data.get("surrogate_held")
    issued = data["issued"]
    if not isinstance(issued, dict) or not all(isinstance(value, str) for value in issued.values()):
        raise ValueError("invalid issued replacements")
    return ChatState(
        chat_id=data["chat_id"],
        net_key=base64.b64decode(data["net_key"], validate=True),
        label_style=data["label_style"],
        entities=entities,
        surrogates={text: Surrogate(v[0], v[1], v[2]) for text, v in data["surrogates"].items()},
        issued=issued,
        # Правило до 15.10.2026 — тройка без границ: оно ищется где угодно, как и искалось.
        rules=rules,
        key_alias=dict(data["key_alias"]),
        reserved_names=set(data.get("reserved_names", ())),
        foreign_labels=set(data["foreign_labels"]),
        counters={key: int(value) for key, value in data["counters"].items()},
        net6={key: int(value) for key, value in data["net6"].items()},
        written=bool(data.get("written", False)),       # чаты до плана 5Б — обычные
        surrogate_held=dict.fromkeys(data["surrogates"]) if held is None else {
            key: None if types is None else tuple(map(EntityType, types))
            for key, types in held.items()
        },
        person_splits={item: dict(spans) for item, spans in data.get("person_splits", {}).items()},
    )
