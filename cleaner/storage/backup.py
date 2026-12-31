"""Проверка зашифрованных полей закрытой резервной копии без вывода расшифрованных данных."""
from __future__ import annotations

import sqlite3
from collections import Counter

from cleaner.native import rust

# Имя таблицы, ключ строки, ключ шифрования и версии появления зашифрованных полей.
_TABLES = (
    ("chats", "id", "id", {"title": 1, "state": 1, "undo": 5, "last_request": 20}),
    ("items", "id", "chat_id", {"original": 1, "sanitized": 1, "risk": 2}),
    ("dictionary", "id", None, {"value": 1, "aliases": 1, "comment": 1}),
    ("patterns", "id", None, {"name": 22, "regex": 22}),
    ("gold", "id", None, {"text": 2, "spans": 2, "metadata": 9}),
    ("providers", "id", None, {"api_key": 3}),
    ("api_keys", "id", None, {"name": 7}),
    ("studio_sessions", "token_hash", None, {"access_token": 15}),
)


def verify_content(
    conn: sqlite3.Connection, version: int, global_key: bytes, chat_keys: dict[str, bytes],
) -> Counter[str]:
    return Counter(rust.storage.verify_content(conn, version, global_key, chat_keys, _TABLES))
