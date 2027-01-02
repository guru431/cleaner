"""ChatState ядра ↔ JSON: состояние чата хранится целиком (раздел 4 спецификации)."""

from cleaner.native import rust

# Список сверяется с полями ChatState тестом: новое поле без сериализации — красный тест.
FIELDS = (
    "chat_id", "net_key", "label_style", "entities", "surrogates", "issued", "rules",
    "key_alias", "reserved_names", "foreign_labels", "counters", "net6", "written", "surrogate_held", "person_splits",
)

state_to_json = rust.state_to_json
state_from_json = rust.state_from_json
