"""Соединение с SQLite, схема, нумерованные миграции и транзакции."""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from pathlib import Path

from cleaner.native import rust

_SCHEMA = Path(__file__).with_name("schema.sql")          # версия 1
_MIGRATIONS = Path(__file__).with_name("migrations")       # 0002_*.sql, 0003_*.sql, …
_NUMBERED = re.compile(r"(\d{4})_[a-z0-9_]+\.sql")


def migrations(directory: Path | None = None) -> list[tuple[int, Path]]:
    """Файлы миграций по возрастанию номера. Номера идут подряд с 2: пропуск — ошибка сборки, а не тихий сбой."""
    paths = (directory or _MIGRATIONS).glob("*.sql")
    return rust.storage.migrations(paths)


SCHEMA_VERSION = max((number for number, _ in migrations()), default=1)


class SchemaError(RuntimeError):
    """Базу нельзя открыть с этой версией приложения."""


def schema_version(conn: sqlite3.Connection, latest: int = SCHEMA_VERSION) -> int:
    return rust.storage.schema_version(conn, latest)


def connect(path: Path | str, *, read_only: bool = False) -> sqlite3.Connection:
    """Соединение без неявных транзакций: границы задаёт transaction()."""
    target = Path(path).absolute().as_uri() + "?mode=ro" if read_only else str(path)
    conn = sqlite3.connect(target, uri=read_only, isolation_level=None, check_same_thread=False)
    rust.storage.configure(conn, read_only)
    return conn


def backup(source: sqlite3.Connection, target: Path) -> None:
    with closing(sqlite3.connect(target)) as copy:
        source.backup(copy)


def _apply(conn: sqlite3.Connection, script: str, version: int) -> None:
    """Скрипт и номер версии — одной транзакцией: сбой посередине не оставляет половину схемы.
    Версия перечитывается под замком: другой процесс мог применить этот номер, пока мы ждали."""
    with transaction(conn):
        return rust.storage.apply_migration(conn, script, version)


def migrate(
    conn: sqlite3.Connection, directory: Path | None = None, *, target: int | None = None,
    global_key: bytes | None = None,
) -> None:
    """Пустая база получает схему версии 1, затем все миграции по порядку, каждую — своей транзакцией."""
    steps = migrations(directory)
    pending = rust.storage.pending_migrations(conn, steps, target, _SCHEMA)
    for number, path in pending:
        script = path.read_text(encoding="utf-8")
        if number != 22:
            _apply(conn, script, number)
            continue

        # На новой базе общего ключа ещё нет, но и шифровать в ней нечего.
        def seal_pattern(value: str, aad: str) -> bytes:
            from cleaner.storage import crypto

            if global_key is None:
                raise SchemaError("Для переноса шаблонов нужен общий ключ")
            return crypto.seal(global_key, value.encode("utf-8"), aad)

        conn.create_function("seal_pattern", 2, seal_pattern)
        try:
            _apply(conn, script, number)
        finally:
            conn.create_function("seal_pattern", 2, None)
        if conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            raise SchemaError("После переноса шаблонов не удалось усечь WAL")



def verify_structure(conn: sqlite3.Connection, version: int) -> None:
    """Сверить обязательные столбцы с настоящими миграциями указанной версии."""
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as expected:
        migrate(expected, target=version)
        return rust.storage.verify_structure(expected, conn)


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            with suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
        raise
