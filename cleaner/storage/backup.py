"""Проверка зашифрованных полей закрытой резервной копии без вывода расшифрованных данных."""
from __future__ import annotations

import base64
import sqlite3
from collections import Counter

from cleaner.native import rust
from cleaner.storage import crypto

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
    if rust is not None:
        return Counter(rust.storage.verify_content(conn, version, global_key, chat_keys, _TABLES))
    checked: Counter[str] = Counter()

    def verify(kind: str, key: bytes | None, blob: bytes, aad: str) -> None:
        if key is None:
            raise ValueError(f"не удалось расшифровать поле {kind} после {checked[kind]} успешных проверок: нет ключа чата")
        try:
            if not isinstance(blob, bytes):
                raise crypto.CryptoError()
            crypto.unseal(key, blob, aad)
        except crypto.CryptoError:
            raise ValueError(f"не удалось расшифровать поле {kind} после {checked[kind]} успешных проверок") from None
        checked[kind] += 1

    for table, identity, chat_column, fields in _TABLES:
        for field, since in fields.items():
            if version < since:
                continue
            column = f"{field}_enc"
            for record_id, chat_id, blob in conn.execute(
                f"SELECT {identity}, {chat_column or 'NULL'}, {column} FROM {table} WHERE {column} IS NOT NULL"
            ):
                kind = f"{table}.{field}"
                verify(kind, global_key if chat_column is None else chat_keys.get(chat_id), blob, f"{kind}:{record_id}")

    if version >= 8:
        for chat_id, conv, direction, digest, local, wire in conn.execute(
            "SELECT c.chat_id, l.conversation, l.direction, l.digest, l.local_enc, l.wire_enc "
            "FROM agent_ledger l LEFT JOIN agent_conversations c ON c.id = l.conversation"
        ):
            for field, blob in (("local", local), ("wire", wire)):
                kind = f"agent_ledger.{field}"
                verify(kind, chat_keys.get(chat_id), blob, f"{kind}:{conv}:{direction}:{digest}")
    if version >= 10:
        for chat_id, record_id, blob in conn.execute(
            "SELECT c.chat_id, r.id, r.content_enc FROM agent_receipts r LEFT JOIN agent_conversations c ON c.id = r.conversation"
        ):
            verify("agent_receipts.content", chat_keys.get(chat_id), blob, f"agent_receipts.content:{record_id}")
    if version >= 16:
        for chat_id, record_id, blob in conn.execute("SELECT chat_id, id, state_enc FROM manual_transfers"):
            verify("manual_transfers.state", chat_keys.get(chat_id), blob, f"manual-transfer:{chat_id}:{record_id}")
    undo = conn.execute("SELECT value FROM settings WHERE key = 'settings.impact.undo'").fetchone()
    if undo and undo[0]:
        kind = "settings.impact.undo"
        try:
            blob = base64.b64decode(undo[0], validate=True)
        except (ValueError, TypeError):
            raise ValueError(f"не удалось декодировать поле {kind}") from None
        verify(kind, global_key, blob, kind)
    return checked
