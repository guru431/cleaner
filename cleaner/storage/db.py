"""Соединение с SQLite, схема, нумерованные миграции и транзакции."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from cleaner.native import rust

_SCHEMA = Path(__file__).with_name("schema.sql")          # версия 1
_MIGRATIONS = Path(__file__).with_name("migrations")       # 0002_*.sql, 0003_*.sql, …


def migrations(directory: Path | None = None) -> list[tuple[int, Path]]:
    """Файлы миграций по возрастанию номера. Номера идут подряд с 2: пропуск — ошибка сборки, а не тихий сбой."""
    paths = (directory or _MIGRATIONS).glob("*.sql")
    return rust.storage.migrations(paths)


SCHEMA_VERSION = max((number for number, _ in migrations()), default=1)


class SchemaError(RuntimeError):
    """Базу нельзя открыть с этой версией приложения."""


def schema_version(conn: sqlite3.Connection, latest: int = SCHEMA_VERSION) -> int:
    return rust.storage.schema_version(conn, latest)


connect = rust.storage.connect
backup = rust.storage.backup
_apply = rust.storage.apply_migration
verify_structure = rust.storage.verify_structure
transaction = rust.storage.Transaction


def migrate(
    conn: sqlite3.Connection, directory: Path | None = None, *, target: int | None = None,
    global_key: bytes | None = None,
) -> None:
    """Пустая база получает схему версии 1, затем все миграции по порядку, каждую — своей транзакцией."""
    rust.storage.migrate(conn, migrations(directory), target, _SCHEMA, global_key, _apply)
