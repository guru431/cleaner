"""ChatState ядра ↔ JSON: состояние чата хранится целиком (раздел 4 спецификации)."""
from __future__ import annotations



from cleaner.core.types import ChatRule, ChatState, Entity, EntityType, Surrogate
from cleaner.native import rust

# Список сверяется с полями ChatState тестом: новое поле без сериализации — красный тест.
FIELDS = (
    "chat_id", "net_key", "label_style", "entities", "surrogates", "issued", "rules",
    "key_alias", "reserved_names", "foreign_labels", "counters", "net6", "written", "surrogate_held", "person_splits",
)


def state_to_json(state: ChatState) -> bytes:
    return rust.state_to_json(state)


def state_from_json(raw: bytes) -> ChatState:
    try:
        return ChatState(**rust.state_from_json(raw, EntityType, Entity, Surrogate, ChatRule))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        raise ValueError("Повреждено состояние чата: неверный формат данных") from None
