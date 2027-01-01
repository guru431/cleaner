"""Проверка зашифрованных полей закрытой резервной копии без вывода расшифрованных данных."""
from __future__ import annotations

import sqlite3
from collections import Counter

from cleaner.native import rust


def verify_content(
    conn: sqlite3.Connection, version: int, global_key: bytes, chat_keys: dict[str, bytes],
) -> Counter[str]:
    return Counter(rust.storage.verify_content(conn, version, global_key, chat_keys))
