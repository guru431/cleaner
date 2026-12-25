import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from cleaner.storage import db
from cleaner.storage.codec import state_to_json


def test_migrate_creates_the_schema_once(tmp_path):
    conn = db.connect(tmp_path / "cleaner.db")
    db.migrate(conn)
    db.migrate(conn)
    tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"users", "sessions", "chats", "items", "dictionary", "patterns", "policies", "settings", "audit"} <= tables
    assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_transaction_rolls_back_on_error(tmp_path):
    conn = db.connect(tmp_path / "cleaner.db")
    db.migrate(conn)
    with pytest.raises(RuntimeError):
        with db.transaction(conn):
            conn.execute("INSERT INTO settings(key, value) VALUES ('a', 'b')")
            raise RuntimeError("сбой посреди записи")
    assert conn.execute("SELECT COUNT(*) FROM settings").fetchone()[0] == 0


def test_newer_schema_is_refused(tmp_path):
    conn = db.connect(tmp_path / "cleaner.db")
    conn.execute(f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}")
    with pytest.raises(RuntimeError):
        db.migrate(conn)


def test_schema_version_is_the_last_migration():
    assert db.SCHEMA_VERSION == max(number for number, _ in db.migrations()) >= 10


def test_version_2_chat_gets_no_provider(tmp_path):
    """Версия 3 (этап 3): у прежних чатов подключение не выбрано — ручной режим, как был."""
    conn = db.connect(tmp_path / "cleaner.db")
    db.migrate(conn)
    conn.execute(
        "INSERT INTO users(id, login, password_hash, role, disabled, created_at) VALUES ('u', 'ivan', 'h', 'user', 0, 't')"
    )
    conn.execute(
        "INSERT INTO chats(id, user_id, title_enc, dek_wrapped, state_enc, version, created_at, updated_at) "
        "VALUES ('c', 'u', x'00', x'00', x'00', 0, 't', 't')"
    )
    assert tuple(conn.execute("SELECT provider_id, model FROM chats").fetchone()) == (None, "")
    assert conn.execute("SELECT COUNT(*) FROM providers").fetchone()[0] == 0


def test_version_1_database_upgrades_in_place(tmp_path):
    conn = db.connect(tmp_path / "cleaner.db")
    conn.executescript(Path(db.__file__).with_name("schema.sql").read_text(encoding="utf-8"))
    conn.execute("PRAGMA user_version = 1")
    conn.execute(
        "INSERT INTO users(id, login, password_hash, role, disabled, created_at) VALUES ('u', 'ivan', 'h', 'user', 0, 't')"
    )
    conn.execute(
        "INSERT INTO chats(id, user_id, title_enc, dek_wrapped, state_enc, version, created_at, updated_at) "
        "VALUES ('c', 'u', x'00', x'00', x'00', 0, 't', 't')"
    )
    for seq, kind in ((1, "input"), (2, "answer")):
        conn.execute(
            "INSERT INTO items(id, chat_id, seq, kind, original_enc, created_at) VALUES (?, 'c', ?, ?, x'00', 't')",
            (f"i{seq}", seq, kind),
        )
    db.migrate(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    rows = [tuple(row) for row in conn.execute(
        "SELECT kind, source, status, meta, model_spans, risk_status, risk_enc, risk_job, reviewed_at FROM items ORDER BY seq"
    )]
    assert rows == [
        ("input", "paste", "done", "{}", "[]", "", None, None, None),
        ("answer", "pasted_answer", "done", "{}", "[]", "", None, None, None),
    ]
    assert conn.execute("SELECT layers FROM chats").fetchone()[0] == "{}"
    tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "gold" in tables


def test_studio_account_migration_keeps_history_with_its_original_owner(tmp_path):
    previous = tmp_path / "migrations"
    previous.mkdir()
    for number, file in db.migrations():
        if number <= 16:
            (previous / file.name).write_bytes(file.read_bytes())

    with closing(db.connect(tmp_path / "cleaner.db")) as conn:
        db.migrate(conn, previous)
        conn.executemany(
            "INSERT INTO users(id, login, password_hash, role, created_at) VALUES (?, ?, ?, ?, 't')",
            [("local", "local", "local-hash", "admin"), ("studio", "studio", "", "user")],
        )
        conn.executemany(
            "INSERT INTO chats(id, user_id, title_enc, dek_wrapped, state_enc, version, created_at, updated_at) "
            "VALUES (?, ?, x'00', x'00', x'00', 0, 't', 't')", [("chat-local", "local"), ("chat-studio", "studio")],
        )
        conn.executemany(
            "INSERT INTO studio_access(issuer, subject, user_id, linked, enabled) VALUES ('issuer', ?, ?, ?, ?)",
            [("linked-local", "local", 1, 1), ("standalone", "studio", 1, 1), ("revoked", None, 0, 0)],
        )
        conn.executemany(
            "INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen_at) VALUES (?, ?, '', 't', 't')",
            [("local-password", "local"), ("local-via-studio", "local"), ("studio", "studio")],
        )
        conn.executemany(
            "INSERT INTO studio_sessions(token_hash, issuer, subject, access_token_enc, checked_at) VALUES (?, 'issuer', ?, x'00', 't')",
            [("local-via-studio", "linked-local"), ("studio", "standalone")],
        )

        db.migrate(conn)
        assert [tuple(row) for row in conn.execute("SELECT id, auth_source, role, password_hash FROM users ORDER BY id")] == [
            ("local", "local", "admin", "local-hash"), ("studio", "studio", "user", ""),
        ]
        assert dict(conn.execute("SELECT id, user_id FROM chats")) == {"chat-local": "local", "chat-studio": "studio"}
        assert dict(conn.execute("SELECT token_hash, user_id FROM sessions")) == {"local-password": "local", "studio": "studio"}
        assert [tuple(row) for row in conn.execute("SELECT subject, user_id, enabled FROM studio_access ORDER BY subject")] == [
            ("linked-local", None, 1), ("revoked", None, 0), ("standalone", "studio", 1),
        ]
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()


def test_failed_migration_leaves_the_previous_version(tmp_path):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "0002_broken.sql").write_text(
        "ALTER TABLE items ADD COLUMN extra TEXT;\nTHIS IS NOT SQL\n", encoding="utf-8"
    )
    conn = db.connect(tmp_path / "cleaner.db")
    with pytest.raises(sqlite3.Error):
        db.migrate(conn, migrations)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
    assert "extra" not in {row["name"] for row in conn.execute("PRAGMA table_info(items)")}


def test_upgrade_erases_only_expired_undo_snapshots(repo):
    user = repo.create_user("synthetic", "unused", "user")
    valid = repo.create_chat(user, "Valid")
    stale = repo.create_chat(user, "Stale")
    for chat in (valid, stale):
        state, version = repo.load_state(chat)
        repo.save_undo(chat, state_to_json(state), version, "mask")
    repo.conn.execute("UPDATE chats SET version = version + 1 WHERE id = ?", (stale,))
    repo.conn.execute("PRAGMA user_version = 20")
    db.migrate(repo.conn, target=21)
    assert repo.undo_snapshot(valid) is not None
    assert repo.undo_snapshot(stale) is None


def test_two_processes_apply_a_migration_once(tmp_path, monkeypatch):
    """Второй процесс прочёл прежнюю версию до того, как первый применил миграцию, — повтора нет."""
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    first = db.connect(tmp_path / "cleaner.db")
    second = db.connect(tmp_path / "cleaner.db")
    db.migrate(first, migrations)
    (migrations / "0002_extra.sql").write_text(
        "-- столбец; с точкой с запятой в комментарии\nALTER TABLE items ADD COLUMN extra TEXT;\n"
        "/* Another ; comment */ UPDATE settings SET value = value || 'x;y';\n",
        encoding="utf-8",
    )
    first.execute("INSERT INTO settings(key, value) VALUES ('a', '')")
    apply = db._apply

    def race(conn, script, version):
        if conn is second:
            db.migrate(first, migrations)      # первый успел между чтением версии и записью
        apply(conn, script, version)

    monkeypatch.setattr(db, "_apply", race)
    db.migrate(second, migrations)
    assert second.execute("PRAGMA user_version").fetchone()[0] == 2
    assert second.execute("SELECT value FROM settings").fetchone()[0] == "x;y"


def test_migration_numbers_must_follow_each_other(tmp_path):
    (tmp_path / "0003_gap.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(RuntimeError):
        db.migrations(tmp_path)
