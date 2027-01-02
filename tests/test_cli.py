import json
import logging
import os
import re
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
import uvicorn
from argon2 import PasswordHasher

from cleaner import __main__ as cli
from cleaner.__main__ import main
from cleaner.storage import crypto, db
from cleaner.storage.repo import Item, Provider, Repository
from cleaner.web import auth


@pytest.fixture(autouse=True)
def guards(monkeypatch):
    """Сторож выхода в сеть ставит перехватчик аудита, которого не снять: в процессе тестов — только запись вызова."""
    calls = []
    monkeypatch.setattr(cli, "_guard_network", calls.append)
    return calls


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Каталог установки: cleaner.toml и файл с паролем; быстрый Argon2; ключа в окружении нет."""
    monkeypatch.setattr(auth, "_hasher", PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1))
    monkeypatch.delenv(crypto.MASTER_KEY_ENV, raising=False)
    config = tmp_path / "cleaner.toml"
    config.write_text(f'[paths]\ndata_dir = "{(tmp_path / "data").as_posix()}"\n', encoding="utf-8")
    monkeypatch.setenv("CLEANER_CONFIG", str(config))
    (tmp_path / "secret.txt").write_text("длинный-пароль-1\n", encoding="utf-8")
    return tmp_path


def init(home) -> str:
    """Выполнить init; вернуть главный ключ из записанного файла окружения."""
    args = ["init", "--admin", "boss", "--env-file", str(home / "cleaner.env"), "--password-file", str(home / "secret.txt")]
    assert main(args) == 0
    name, value = (home / "cleaner.env").read_text(encoding="ascii").strip().split("=", 1)
    assert name == crypto.MASTER_KEY_ENV
    return value


def open_repo(path, key: str, clock) -> Repository:
    return Repository(db.connect(path), crypto.master_key_from_env({crypto.MASTER_KEY_ENV: key}), clock)


@pytest.mark.parametrize("password", ["", "\n", "short\n"])
def test_init_rejects_an_empty_or_short_password_file(home, capsys, password):
    (home / "secret.txt").write_text(password, encoding="utf-8")
    assert main(["init", "--admin", "boss", "--env-file", str(home / "cleaner.env"),
                 "--password-file", str(home / "secret.txt")]) == 1
    assert "пароль короче" in capsys.readouterr().err
    assert not (home / "cleaner.env").exists()


def test_secret_ignores_utf8_signature_and_reads_only_the_first_line(tmp_path):
    password = tmp_path / "secret.txt"
    password.write_text(" пароль с пробелами \nследующая строка", encoding="utf-8-sig")
    assert cli._secret(str(password), "") == " пароль с пробелами "


def test_native_lock_interoperates_with_the_previous_service(home, monkeypatch, clock):
    """An update must not rotate a master key still in use by the old service."""
    monkeypatch.setattr(cli, "SystemClock", lambda: clock)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    target = home / "other.env"
    with (home / "data" / "cleaner.db.lock").open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            assert main(["key", "rotate", "--env-file", str(target)]) == 1
            assert not target.exists()
        finally:
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
    assert main(["key", "checkpoint"]) == 0


def test_private_write_only_cleans_up_its_own_file(tmp_path, monkeypatch):
    target = tmp_path / "synthetic.env"

    def fail(_fd):
        raise OSError("flush failed")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError, match="flush failed"):
        cli._write_private(target, b"example", durable=True)
    assert not target.exists()
    target.write_bytes(b"other")
    with pytest.raises(FileExistsError):
        cli._write_private(target, b"example", durable=True)
    assert target.read_bytes() == b"other"


def test_init_creates_the_database_the_key_and_the_admin(home, clock):
    key = init(home)
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    assert [(u.login, u.role) for u in repo.users()] == [("boss", "admin")]
    repo.conn.close()
    again = ["init", "--admin", "boss", "--env-file", str(home / "other.env"), "--password-file", str(home / "secret.txt")]
    assert main(again) == 1 and not (home / "other.env").exists()


def test_cli_checks_existing_key_before_any_writable_open(home, monkeypatch, clock):
    monkeypatch.setattr(cli, "SystemClock", lambda: clock)
    key = init(home)
    connect = db.connect
    connections = []

    def tracked(path, *, read_only=False):
        conn = connect(path, read_only=read_only)
        connections.append((read_only, conn))
        return conn

    monkeypatch.setattr(db, "connect", tracked)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.key_line(bytes(range(32))).split("=", 1)[1])
    assert main(["apikey", "list"]) == 1
    assert [mode for mode, _ in connections] == [True]
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    assert main(["apikey", "list"]) == 0
    assert [mode for mode, _ in connections] == [True, True, False]
    for _, conn in connections:
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")


def test_init_flushes_the_key_before_opening_sqlite(home, monkeypatch):
    fsync, connect = os.fsync, db.connect
    order = []

    def flush(fd):
        order.append("flush")
        fsync(fd)

    def open_db(path):
        order.append("open")
        return connect(path)

    monkeypatch.setattr(cli.os, "fsync", flush)
    monkeypatch.setattr(db, "connect", open_db)
    init(home)
    assert order[0] == "flush" and order[-1] == "open"


def test_init_that_failed_to_create_the_database_leaves_nothing_behind(home, monkeypatch, clock):
    """Ревью 24.10.2026: ключ пишется раньше базы, и сбой её создания оставлял файл ключа — повторный init упирался в
    «файл ключа уже есть». Неудачный init не оставляет ни ключа, ни базы: им нечего защищать."""
    def full_disk(*args):
        raise sqlite3.OperationalError("database or disk is full")

    create_user = Repository.create_user
    monkeypatch.setattr(Repository, "create_user", full_disk)
    args = ["init", "--admin", "boss", "--env-file", str(home / "cleaner.env"), "--password-file", str(home / "secret.txt")]
    assert main(args) == 1
    assert not (home / "cleaner.env").exists() and list((home / "data").iterdir()) == []
    monkeypatch.setattr(Repository, "create_user", create_user)
    key = init(home)
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    assert [u.login for u in repo.users()] == ["boss"]
    repo.conn.close()


def test_parallel_init_reserves_the_database_across_distinct_key_paths(home, monkeypatch, clock):
    ready = Barrier(2, timeout=3)
    hash_password = auth.hash_password

    def overlap(password):
        ready.wait()
        return hash_password(password)

    def initialize(name):
        return main(["init", "--admin", name, "--env-file", str(home / f"{name}.env"),
                     "--password-file", str(home / "secret.txt")])

    monkeypatch.setattr(auth, "hash_password", overlap)
    names = ("first", "second")
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(initialize, names))
    assert sorted(results) == [0, 1]
    winner = names[results.index(0)]
    [keyfile] = home.glob("*.env")
    assert keyfile.stem == winner
    key = keyfile.read_text(encoding="ascii").strip().split("=", 1)[1]
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    try:
        assert [user.login for user in repo.users()] == [winner]
    finally:
        repo.conn.close()


@pytest.mark.integration
def test_users_key_export_import_and_backup(home, monkeypatch, clock, capsys):
    key = init(home)
    secret = str(home / "secret.txt")
    assert main(["user", "add", "ivan", "--password-file", secret]) == 1          # ключа в окружении нет
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    assert main(["user", "add", "ivan", "--password-file", secret]) == 0
    assert main(["user", "disable", "ivan"]) == 0
    assert main(["user", "passwd", "boss", "--password-file", secret]) == 0
    assert main(["user", "disable", "nobody"]) == 1
    restored = home / "restored.env"
    flush, synced = os.fsync, []
    with monkeypatch.context() as patch:
        def record(fd):
            flush(fd)
            synced.append(os.fstat(fd))

        patch.setattr(os, "fsync", record)
        assert main(["key", "export", str(home / "key.bin"), "--passphrase-file", secret]) == 0
        assert main(["key", "import", str(home / "key.bin"), "--passphrase-file", secret, "--env-file", str(restored)]) == 0
        for path in (home / "key.bin", restored):
            assert any(os.path.samestat(stat, path.stat()) for stat in synced)
    assert restored.read_text(encoding="ascii") == (home / "cleaner.env").read_text(encoding="ascii")
    assert main(["backup", str(home / "copy.db")]) == 0
    verify = ["backup-verify", str(home / "copy.db"), "--key-file", str(home / "key.bin"), "--passphrase-file", secret]
    copy_bytes = (home / "copy.db").read_bytes()
    assert main(verify) == 0 and (home / "copy.db").read_bytes() == copy_bytes
    capsys.readouterr()
    assert main(verify + ["--full", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and not report["restore_rehearsal"] and report["checks"]["content"]
    assert report["total"] == sum(report["fields"].values()) and str(home) not in str(report)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.encode_key(crypto.new_key()))
    assert main(["key", "export", str(home / "wrong.bin"), "--passphrase-file", secret]) == 0
    assert main(verify[:3] + [str(home / "wrong.bin")] + verify[4:]) == 1
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    copy = open_repo(home / "copy.db", key, clock)
    assert {(u.login, u.disabled) for u in copy.users()} == {("boss", False), ("ivan", True)}
    copy.conn.close()
    assert main(["backup", str(home / "copy.db")]) == 1                           # существующий файл не трогается


def test_backup_failure_leaves_no_final_name_or_staging_files(home, monkeypatch):
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    target = home / "backup.db"

    def interrupted(self, staged):
        staged.write_bytes(b"synthetic partial backup")
        assert not target.exists()
        raise OSError("simulated backup write failure")

    with monkeypatch.context() as patch:
        patch.setattr(db, "backup", interrupted)
        assert main(["backup", str(target)]) == 1
    assert not target.exists() and not list(home.glob(".cleaner-backup-*"))
    assert main(["backup", str(target)]) == 0


def test_backup_publishes_without_replacing_a_concurrent_target(home, monkeypatch):
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    target = home / "backup.db"
    backup = db.backup

    def race(self, staged):
        backup(self, staged)
        target.write_bytes(b"another owner")

    monkeypatch.setattr(db, "backup", race)
    assert main(["backup", str(target)]) == 1
    assert target.read_bytes() == b"another owner" and not list(home.glob(".cleaner-backup-*"))


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_backup_refuses_a_destination_with_an_existing_sqlite_sidecar(home, monkeypatch, suffix):
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    target = home / "backup.db"
    sidecar = target.with_name(target.name + suffix)
    sidecar.write_bytes(b"existing file")
    assert main(["backup", str(target)]) == 1
    assert not target.exists() and sidecar.read_bytes() == b"existing file"


def test_backup_checks_staged_snapshot_against_the_callers_key(home, monkeypatch, capsys):
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    backup = db.backup

    def rotate_then_snapshot(source, staged):
        conn = db.connect(home / "data" / "cleaner.db")
        try:
            from cleaner.clock import SystemClock

            repo = Repository(conn, crypto.master_key_from_env({crypto.MASTER_KEY_ENV: key}), SystemClock())
            repo.rotate_master(crypto.new_key())
            backup(source, staged)
        finally:
            conn.close()

    monkeypatch.setattr(db, "backup", rotate_then_snapshot)
    target = home / "backup.db"
    assert main(["backup", str(target)]) == 1
    assert "ключ копии изменился" in capsys.readouterr().err and not target.exists()


@pytest.mark.integration
def test_rehearse_recovery_from_separate_database_and_key(home, monkeypatch, clock, offline_env):
    from fastapi.testclient import TestClient

    from cleaner.service import ChatService

    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    original = "Письмо на probe@example.test"
    source = home / "data" / "cleaner.db"
    repo = open_repo(source, key, clock)
    try:
        user = repo.user_by_login("boss")
        chat = repo.create_chat(user.id, "Synthetic recovery chat")
        item = ChatService(repo).add_input(chat, user.id, original)
        assert "<EMAIL_1>" in repo.item(chat, item.id).sanitized
        api_key = auth.new_api_key()
        repo.add_api_key(user.id, "Recovery rehearsal", auth.token_hash(api_key), api_key[-4:])
        legacy = 19  # Последняя схема без last_request_enc (миграция 0020).
        repo.conn.execute("ALTER TABLE chats DROP COLUMN last_request_enc")
        repo.conn.execute("DROP TABLE patterns")
        repo.conn.execute("CREATE TABLE patterns(id TEXT PRIMARY KEY, name TEXT NOT NULL, regex TEXT NOT NULL, "
                          "type TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)")
        repo.conn.execute("INSERT INTO patterns VALUES ('test', 'Synthetic', 'TestMarker42', 'TERM', 1)")
        repo.conn.execute(f"PRAGMA user_version = {legacy}")

        data_copy, key_copy, recovered = (home / component for component in ("data-copy", "key-copy", "recovered"))
        for directory in (data_copy, key_copy, recovered):
            directory.mkdir()
        snapshot, wrapped_key = data_copy / "cleaner.db", key_copy / "key.bin"
        passphrase = ["--passphrase-file", str(home / "secret.txt")]
        assert main(["key", "export", str(wrapped_key), *passphrase]) == 0, "key export"
        assert main(["backup", str(snapshot)]) == 0, "live snapshot"
        assert repo.conn.execute("PRAGMA user_version").fetchone()[0] == legacy, "source schema"
        assert repo.item(chat, item.id).original == original, "source data in WAL"
        assert main(["backup-verify", str(snapshot), "--key-file", str(wrapped_key), *passphrase, "--full"]) == 0, "verify"
    finally:
        repo.conn.close()

    monkeypatch.delenv(crypto.MASTER_KEY_ENV)
    env_file = recovered / "cleaner.env"
    assert main(["key", "import", str(wrapped_key), "--env-file", str(env_file), *passphrase]) == 0, "key import"
    _, recovered_key = env_file.read_text(encoding="ascii").strip().split("=", 1)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, recovered_key)
    database = recovered / "cleaner.db"
    database.write_bytes(snapshot.read_bytes())
    config = recovered / "cleaner.toml"
    config.write_text(f'[paths]\ndata_dir = "{recovered.as_posix()}"\n', encoding="utf-8")
    checked = []

    def serve(app, **kwargs):
        with TestClient(app) as client:
            headers = {"X-Cleaner-Key": api_key}
            response = client.get("/api/v1/chats", headers=headers)
            assert response.status_code == 200 and any(row["id"] == chat for row in response.json()), "chat"
            response = client.post(f"/api/v1/chats/{chat}/restore", headers=headers, json={"text": "<EMAIL_1>"})
            assert response.status_code == 200 and response.json()["restored"] == "probe@example.test", "restoration"
            checked.append(True)

    monkeypatch.setattr(uvicorn, "run", serve)
    assert main(["--config", str(config), "serve"]) == 0 and checked, "service startup"
    with sqlite3.connect(database) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION, "migration"
        assert conn.execute("SELECT typeof(name_enc), typeof(regex_enc) FROM patterns").fetchone() == ("blob", "blob")


@pytest.mark.integration
def test_backup_verify_full_authenticates_the_encrypted_contents(home, monkeypatch, clock, capsys):
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    chat_id = repo.create_chat(repo.user_by_login("boss").id, "invented title")
    for i in range(3):
        repo.add_item(chat_id, Item(f"invented-item-{i}", 0, "input", "invented original", None))
    repo.conn.close()
    target, keyfile = home / "copy.db", home / "key.bin"
    passphrase = ["--passphrase-file", str(home / "secret.txt")]
    assert main(["key", "export", str(keyfile), *passphrase]) == 0
    assert main(["backup", str(target)]) == 0
    verify = ["backup-verify", str(target), "--key-file", str(keyfile), *passphrase]
    original = target.read_bytes()
    assert main([*verify, "--full"]) == 0 and target.read_bytes() == original
    output = capsys.readouterr().out
    assert "items.original: 3" in output and "invented original" not in output
    assert "обёрток ключей чатов 1." in output
    conn = sqlite3.connect(target)
    with conn:
        conn.execute("UPDATE items SET original_enc = ?", (b"\x00" * 30,))
    conn.close()
    assert main(verify) == 0
    assert main([*verify, "--full"]) == 1
    error = capsys.readouterr().err
    assert "items.original" in error and "invented-item" not in error


def test_user_role_keeps_the_last_active_admin(home, monkeypatch, clock):
    """Идея «Смена роли…»: cleaner user role меняет роль на месте; последнего активного администратора (отключённый
    не в счёт) команда роли не лишает. Роль задаётся явно: без --role команда ничего не меняет."""
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    secret = str(home / "secret.txt")
    assert main(["user", "add", "anna", "--role", "admin", "--password-file", secret]) == 0
    assert main(["user", "disable", "anna"]) == 0
    assert main(["user", "role", "boss", "--role", "user"]) == 1
    assert main(["user", "role", "anna"]) == 1
    assert main(["user", "role", "nobody", "--role", "admin"]) == 1
    assert main(["user", "add", "ivan", "--password-file", secret]) == 0
    assert main(["user", "role", "ivan", "--role", "admin"]) == 0
    assert main(["user", "role", "boss", "--role", "user"]) == 0
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    assert {u.login: u.role for u in repo.users()} == {"anna": "admin", "boss": "user", "ivan": "admin"}
    ivan, boss = repo.user_by_login("ivan").id, repo.user_by_login("boss").id
    assert [e.details for e in repo.audit_events("user_role_changed")] == [
        {"target": boss, "role": "user", "by": "cli"}, {"target": ivan, "role": "admin", "by": "cli"},
    ]
    repo.conn.close()


def test_key_rotate_rewraps_the_keys_and_the_old_key_no_longer_opens_the_base(home, monkeypatch, clock):
    """Идея «Смена главного ключа»: обёртки ключей чатов и общего ключа — новым ключом одной транзакцией, затем
    контрольная точка WAL; содержимое читается новым ключом, прежний не открывает ни базу, ни её файлы."""
    key = init(home)
    database = home / "data" / "cleaner.db"
    repo = open_repo(database, key, clock)
    chat = repo.create_chat(repo.users()[0].id, "Вымышленный чат")
    repo.add_dictionary("never", "вымышленное-значение")
    old_wrap = repo.conn.execute("SELECT dek_wrapped FROM chats").fetchone()[0]
    old_global = repo.setting("global_dek")
    repo.conn.close()
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.encode_key(crypto.new_key()))       # не тот ключ: ничего не меняется
    assert main(["key", "rotate", "--env-file", str(home / "new.env")]) == 1
    assert not (home / "new.env").exists()
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    assert main(["key", "rotate", "--env-file", str(home / "new.env")]) == 0
    name, new_key = (home / "new.env").read_text(encoding="ascii").strip().split("=", 1)
    assert name == crypto.MASTER_KEY_ENV and new_key != key
    fresh = open_repo(database, new_key, clock)
    assert fresh.chat(chat).title == "Вымышленный чат"
    assert [row.value for row in fresh.dictionary()] == ["вымышленное-значение"]
    assert fresh.audit_events(limit=1)[0].details == {"chats": 1, "wal": "truncated", "by": "cli"}
    fresh.conn.close()
    stale = db.connect(database)
    try:
        with pytest.raises(crypto.CryptoError):
            Repository(stale, crypto.master_key_from_env({crypto.MASTER_KEY_ENV: key}), clock)
    finally:
        stale.close()
    raw = b"".join(path.read_bytes() for path in (home / "data").glob("cleaner.db*"))
    assert old_wrap not in raw and old_global.encode("ascii") not in raw


def test_rotation_audit_failure_reports_the_committed_key(home, monkeypatch, clock, capsys):
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))

    def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError("synthetic audit failure")

    monkeypatch.setattr(Repository, "audit", unavailable)
    assert main(["key", "rotate", "--env-file", str(home / "new.env")]) == 2
    captured = capsys.readouterr()
    assert "Главный ключ сменён" in captured.out
    assert "аудит" in captured.err
    new_key = (home / "new.env").read_text(encoding="ascii").strip().split("=", 1)[1]
    fresh = open_repo(home / "data" / "cleaner.db", new_key, clock)
    fresh.conn.close()


def test_rotation_preserves_the_new_key_if_interrupted_after_commit(home, monkeypatch):
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    target = home / "new.env"
    rotate = Repository.rotate_master

    def interrupted(repo, key):
        assert target.is_file()
        rotate(repo, key)
        raise KeyboardInterrupt

    monkeypatch.setattr(Repository, "rotate_master", interrupted)
    with pytest.raises(KeyboardInterrupt):
        main(["key", "rotate", "--env-file", str(target)])
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, target.read_text(encoding="ascii").strip().split("=", 1)[1])
    assert main(["key", "check"]) == 0


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL")
def test_private_write_refuses_before_writing_if_acl_setup_fails(tmp_path, monkeypatch):
    target = tmp_path / "synthetic.env"

    def denied(path):
        assert not path.exists()
        raise PermissionError("synthetic ACL failure")

    monkeypatch.setattr(cli, "_windows_private", denied)
    with pytest.raises(PermissionError):
        cli._write_private(target, b"synthetic key")
    assert not target.exists()


@pytest.mark.integration
@pytest.mark.skipif(os.name != "nt", reason="Windows DACL")
def test_private_write_protects_the_acl_and_grants_only_owner_rights(tmp_path):
    target = tmp_path / "synthetic.env"
    cli._write_private(target, b"synthetic key")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "(Get-Acl -LiteralPath $env:CLEANER_ACL_TEST_PATH).Sddl"],
        env={**os.environ, "CLEANER_ACL_TEST_PATH": str(target)}, capture_output=True, text=True, check=True, timeout=10,
    )
    assert "D:P(A;;FA;;;OW)" in result.stdout
    assert target.read_bytes() == b"synthetic key"
    with pytest.raises(FileExistsError):
        cli._write_private(target, b"replacement")
    assert target.read_bytes() == b"synthetic key"


def test_key_rotation_and_separate_checkpoint_with_an_external_reader(home, monkeypatch, capsys, clock):
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    database = home / "data" / "cleaner.db"
    reader = db.connect(database)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM chats").fetchone()
    connect = db.connect

    def impatient(path, *, read_only=False):
        conn = connect(path, read_only=read_only)
        conn.execute("PRAGMA busy_timeout = 0")        # без трёх ожиданий по 5 с
        return conn

    monkeypatch.setattr(db, "connect", impatient)
    capsys.readouterr()
    try:
        assert main(["key", "rotate", "--env-file", str(home / "new.env")]) == 2
    finally:
        reader.execute("COMMIT")
        reader.close()
    assert "журнал WAL не усечён" in capsys.readouterr().err
    name, new_key = (home / "new.env").read_text(encoding="ascii").strip().split("=", 1)
    assert name == crypto.MASTER_KEY_ENV and new_key != key
    fresh = open_repo(database, new_key, clock)
    assert fresh.audit_events("master_key_rotated")[0].details == {"chats": 0, "wal": "busy", "by": "cli"}
    fresh.conn.close()
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, new_key)
    assert main(["key", "check"]) == main(["key", "checkpoint"]) == 0


def test_key_rotate_refuses_while_the_service_runs(home, monkeypatch, offline_env, capsys, clock):
    """Ревью: простаивающее соединение службы не мешает ни транзакции, ни усечению WAL, а служба держит прежний ключ в
    памяти и обёртывает им ключи новых чатов — после перезапуска с новым ключом они не открываются. Служба держит замок
    рядом с базой: rotate при нём отказывает, ничего не меняя, а служба не стартует, пока идёт смена."""
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    rotated = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: rotated.append(main(["key", "rotate", "--env-file", str(home / "new.env")])))
    capsys.readouterr()
    assert main(["serve"]) == 0
    assert rotated == [1] and not (home / "new.env").exists()
    assert "служба работает" in capsys.readouterr().err
    open_repo(home / "data" / "cleaner.db", key, clock).conn.close()          # база под прежним ключом
    started, rotate = [], Repository.rotate_master

    def rotating(self, new_master):
        started.append(main(["serve"]))
        return rotate(self, new_master)

    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: None)
    monkeypatch.setattr(Repository, "rotate_master", rotating)
    assert main(["key", "rotate", "--env-file", str(home / "new.env")]) == 0
    assert started == [1]


def test_apikey_add_list_disable(home, monkeypatch, capsys, clock):
    """FR-13.1: ключ выпускается командой для проектов, которые заводятся сценарием; печатается один раз."""
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    capsys.readouterr()
    assert main(["apikey", "add", "boss", "--name", "ci"]) == 0
    issued = capsys.readouterr().out
    assert re.fullmatch(r"ck_[A-Za-z0-9_-]{43}\n", issued)
    issued = issued.strip()
    assert main(["apikey", "list"]) == 0
    listing = capsys.readouterr().out
    [line] = listing.splitlines()
    key_id, login, name, tail, status, upstream = line.split("\t")
    assert (login, name, tail, status, upstream) == ("boss", "ci", f"…{issued[-4:]}", "active", "-")
    assert issued not in listing
    assert main(["apikey", "disable", key_id]) == 0
    assert main(["apikey", "list"]) == 0
    assert capsys.readouterr().out.rstrip("\n").split("\t")[-2] == "disabled"
    assert main(["apikey", "add", "nobody", "--name", "x"]) == 1
    assert main(["apikey", "disable", "нет"]) == 1
    assert main(["apikey", "add", "boss", "--name", " "]) == 1
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    assert [(e.event, e.details) for e in repo.audit_events(limit=2)] == [
        ("key_disabled", {"id": key_id, "by": "cli", "owner": repo.api_key(key_id).user_id}),
        ("key_created", {"id": key_id, "by": "cli", "owner": repo.api_key(key_id).user_id}),
    ]
    assert all(event.user_id is None for event in repo.audit_events(limit=2))
    assert main(["apikey", "add", "boss", "--name", "a\tb"]) == 1
    assert issued.encode("ascii") not in b"".join(p.read_bytes() for p in (home / "data").glob("cleaner.db*"))
    repo.conn.close()


def test_apikey_add_subscription_needs_an_admin(home, monkeypatch, capsys, clock):
    """Ключ с подпиской — только у администратора (SEC-20), и командой тоже."""
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    repo.create_user("ivan", auth.hash_password("пароль-для-тестов"), "user")
    repo.conn.close()
    capsys.readouterr()
    assert main(["apikey", "add", "ivan", "--name", "агент", "--subscription", "claude"]) == 1
    assert main(["apikey", "add", "boss", "--name", "агент", "--subscription", "chatgpt", "--model", "gpt-6.1-sol"]) == 0
    assert re.fullmatch(r"ck_[A-Za-z0-9_-]{43}\n", capsys.readouterr().out)
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    [stored] = repo.api_keys()
    assert (stored.upstream, stored.models) == ("chatgpt-subscription", ("gpt-6.1-sol",))


def test_apikey_add_gateway_key(home, monkeypatch, capsys, clock):
    """Ключ шлюза агентов командой: подключение и модели проверяются, как в форме страницы «Ключи»."""
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    anthropic = repo.add_provider(Provider("", "Заглушка", "anthropic", "http://127.0.0.1:9", "x-api-key", "sk-1", ("m-1", "m-2")))
    openai = repo.add_provider(Provider("", "OpenAI", "openai", "https://llm.example/v1", "bearer", "sk-2", ("g-1",)))
    repo.conn.close()
    capsys.readouterr()
    for extra in (["--provider", "нет"], ["--provider", openai, "--model", "m-1"], ["--provider", anthropic, "--model", "m-9"]):
        assert main(["apikey", "add", "boss", "--name", "агент", *extra]) == 1, extra
    assert main(["apikey", "add", "boss", "--name", "агент", "--provider", anthropic, "--model", "m-2"]) == 0
    assert re.fullmatch(r"ck_[A-Za-z0-9_-]{43}\n", capsys.readouterr().out)
    assert main(["apikey", "list"]) == 0
    assert capsys.readouterr().out.rstrip("\n").split("\t")[-1] == f"provider:{anthropic}"
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    [stored] = repo.api_keys()
    assert (stored.upstream, stored.models) == (f"provider:{anthropic}", ("m-2",))
    repo.conn.close()


def test_serve_needs_tls_off_loopback_and_runs_without_the_access_log(home, monkeypatch, guards):
    for name in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY", "DO_NOT_TRACK", "TOKENIZERS_PARALLELISM"):
        monkeypatch.setenv(name, "")
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    calls = []
    monkeypatch.setenv("CLIENTS", "192.0.2.0/24")
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append((app.state.network_access, kwargs)))
    config, data = home / "cleaner.toml", f'[paths]\ndata_dir = "{(home / "data").as_posix()}"\n'
    config.write_text('[server]\nhost = "10.20.0.10"\n' + data, encoding="utf-8")
    assert main(["serve"]) == 1 and calls == []
    config.write_text('[server]\nhost = "10.20.0.10"\ntls_cert = "c.pem"\ntls_key = "k.pem"\n' + data, encoding="utf-8")
    assert main(["serve"]) == 0
    [(access, kwargs)] = calls
    assert (kwargs["host"], kwargs["ssl_certfile"], kwargs["access_log"]) == ("10.20.0.10", "c.pem", False)
    assert access.permits("10.20.0.10") and access.permits("192.0.2.99") and not access.permits("198.51.100.99")
    assert kwargs["proxy_headers"] is False
    assert len(guards) == 1                                  # сторож выхода в сеть — до запуска службы
    assert os.environ["HF_HUB_OFFLINE"] == "1" and os.environ["TRANSFORMERS_OFFLINE"] == "1"
    # Обзор плана 2+4, m-7: предупреждения Docling бывают с текстом ячеек документа — в журнал службы они не идут.
    assert all(logging.getLogger(name).level == logging.CRITICAL for name in ("docling", "transformers", "gliner"))


def test_serve_records_the_code_fingerprint_and_guards_the_settings_hosts(home, monkeypatch, guards, offline_env, capsys, clock):
    """Идеи «Видимый отпечаток установленного кода» и «Сторож выхода в сеть»: запуск — событие журнала и строка
    журнала службы с отпечатком; сторож разрешает шлюз, все настроенные подключения и подписки действующих ключей."""
    from cleaner import version

    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: None)
    capsys.readouterr()
    assert main(["serve"]) == 0
    build = version.current()
    assert f"Код: {build.short} от {build.date}" in capsys.readouterr().err
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    try:
        [started] = repo.audit_events("service_started")
        assert started.details == {"code": build.digest, "date": build.date}
        on = repo.add_provider(Provider("", "Вкл", "openai", "https://llm.example/v1", "bearer", "sk-1", ("m",)))
        repo.add_provider(Provider("", "Выкл", "openai", "https://off.example/v1", "bearer", "sk-2", ("m",), enabled=False))
        owner = repo.users()[0].id
        repo.add_api_key(owner, "агент", auth.token_hash("ck_a"), "ck_a", "claude-subscription")
        repo.disable_api_key(repo.add_api_key(owner, "старый", auth.token_hash("ck_b"), "ck_b", "chatgpt-subscription"))
        # Выключенное подключение — тоже: его «Проверить» администратор запускает явно, адрес задал он же.
        assert on and sorted(cli._egress_targets(repo)) == [
            ("127.0.0.1", 30000), ("api.anthropic.com", 443), ("llm.example", 443), ("off.example", 443),
        ]
    finally:
        repo.conn.close()


def test_verify_prints_the_code_fingerprint_first(capsys):
    from cleaner import version

    assert main(["verify"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == version.current().line() and lines[-1].startswith("OK:")


@pytest.fixture
def offline_env(monkeypatch):
    """serve ставит переменные OFFLINE в окружение процесса: после теста — прежние значения."""
    for name in cli.OFFLINE:
        monkeypatch.setenv(name, "")


def test_serve_exits_without_waiting_for_jobs_the_stop_left_running(home, monkeypatch, offline_env):
    """Если потоки ещё работают, соединение остаётся открытым вплоть до выхода процесса."""
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    left, exits = [0], []

    def run(app, **kwargs):
        app.state.unfinished_jobs = left[0]          # столько заданий остановка службы не дождалась (app.lifespan)
        exits.append(app.state.repo.conn)

    def exit_now():
        assert exits[-1].execute("SELECT 1").fetchone()[0] == 1
        exits.append("exit")

    monkeypatch.setattr(uvicorn, "run", run)
    monkeypatch.setattr(cli, "_exit_now", exit_now)
    assert main(["serve"]) == 0 and "exit" not in exits      # все дождались: обычный выход
    left[0] = 1
    main(["serve"])
    assert exits[-1] == "exit"
    with pytest.raises(sqlite3.ProgrammingError):
        exits[-2].execute("SELECT 1")


# Служба в отдельном процессе: задание идёт дольше ожидания остановки, сигнал — когда порт уже слушается.
_STUCK_SERVE = """
import signal, socket, sys, threading, time
import cleaner.web.app as web
from cleaner.__main__ import main
from cleaner.web.jobs import Jobs

port, sig, create_app = int(sys.argv[1]), getattr(signal, sys.argv[2]), web.create_app

def stop_when_listening():
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            break
        except OSError:
            time.sleep(0.05)
    signal.raise_signal(sig)

def stuck_app(*args, **kwargs):
    app = create_app(*args, jobs=Jobs(stop_wait=0.1), **kwargs)
    app.state.jobs.submit(threading.Event().wait, 60)
    threading.Thread(target=stop_when_listening, daemon=True).start()
    return app

web.create_app = stuck_app
sys.exit(main(["serve"]))
"""


@pytest.mark.integration
@pytest.mark.parametrize("sig", ["SIGTERM", "SIGINT"])
def test_service_process_ends_right_after_the_stop_marks_unfinished_jobs(home, monkeypatch, sig):
    """Находка «Small gaps left by the findings batch of 15.10»: по SIGTERM (systemd) uvicorn после остановки
    повторяет сигнал, и процесс кончается сразу; по SIGINT (Ctrl+C) uvicorn.run возвращается, и процесс жил,
    пока задание не кончится. Около трёх секунд на запуск дочернего процесса — поэтому integration."""
    key = init(home)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = home / "cleaner.toml"
    config.write_text(config.read_text(encoding="utf-8") + f"[server]\nport = {port}\n", encoding="utf-8")
    env = {**os.environ, crypto.MASTER_KEY_ENV: key, "CLEANER_CONFIG": str(config)}
    root = Path(__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, "-c", _STUCK_SERVE, str(port), sig], cwd=root, env=env, capture_output=True, timeout=20,
    )
    assert done.returncode == 0 or sig == "SIGTERM", done.stderr.decode(errors="replace")[-2000:]


def test_eval_control_gate_rejects_an_empty_control_partition(home, monkeypatch, capsys):
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, init(home))
    assert main(["eval", "--partition", "control", "--layers", "1-3", "--require-targets"]) == 3
    assert "QA-3" in capsys.readouterr().err


def test_models_verify_names_what_is_missing(home, capsys):
    config = home / "cleaner.toml"
    config.write_text(
        f'[paths]\ndata_dir = "{(home / "data").as_posix()}"\nmodels_dir = "{(home / "models").as_posix()}"\n',
        encoding="utf-8",
    )
    assert main(["models", "verify", "--only", "docling"]) == 1
    assert "docling: нет каталога" in capsys.readouterr().out


def test_eval_measures_the_gold_set_and_guards_against_a_drop(home, monkeypatch, capsys, clock, offline_env):
    """FR-12.5, QA-6. Код выхода: 2 — сопоставимого базового замера нет, 1 — полнота упала, 0 — не упала."""
    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    database = home / "data" / "cleaner.db"
    repo = open_repo(database, key, clock)
    repo.add_gold(None, "почта a@x.example", [{"start": 6, "end": 17, "type": "EMAIL", "entity": 0, "origin": "detector"}])
    repo.conn.close()
    assert main(["eval", "--layers", "1-3"]) == 2
    out = capsys.readouterr().out
    assert "EMAIL | 1.000 (1/1)" in out and "НЕ ПРОВЕРЕНО: слои 1-3: базового замера нет" in out and "QA-6 не проверена" in out
    assert main(["eval", "--layers", "1-3", "--save-baseline"]) == 2
    assert "Замер сохранён как базовый для слоёв 1-3" in capsys.readouterr().out
    assert main(["eval", "--layers", "1-3"]) == 0
    assert "ни один класс не упал" in capsys.readouterr().out

    repo = open_repo(database, key, clock)
    repo.add_gold(None, "звонил Петров", [{"start": 7, "end": 13, "type": "PERSON", "entity": 0, "origin": "detector"}])
    repo.conn.close()
    assert main(["eval", "--layers", "1-3", "--save-baseline"]) == 2          # набор другой: замена — только явно
    out = capsys.readouterr().out
    assert "снят на другом наборе (примеров было 1, сейчас 2)" in out and "--replace-baseline" in out
    assert main(["eval", "--layers", "1-3", "--replace-baseline"]) == 2
    assert "Замер сохранён как базовый" in capsys.readouterr().out

    repo = open_repo(database, key, clock)
    stored = json.loads(repo.setting("eval.baseline"))
    stored["datasets"]["gold"]["1-3"]["classes"]["ФИО"] = [1, 1]                # прежде имя скрывалось
    repo.set_setting("eval.baseline", json.dumps(stored, ensure_ascii=False))
    repo.conn.close()
    assert main(["eval", "--layers", "1-3", "--save-baseline"]) == 1
    out = capsys.readouterr().out
    assert "ПОЛНОТА УПАЛА: слои 1-3, «ФИО»: 1.000 → 0.000 (1 → 0 из 1)" in out and "не сохранён" in out
    repo = open_repo(database, key, clock)
    assert json.loads(repo.setting("eval.baseline"))["datasets"]["gold"]["1-3"]["classes"]["ФИО"] == [1, 1]
    assert "Петров" not in repo.setting("eval.passport") and "a@x" not in repo.setting("eval.passport")
    repo.conn.close()


def test_eval_of_an_open_set_checks_its_manifest_and_keeps_its_own_baseline(home, monkeypatch, capsys, clock, offline_env):
    """Идея аудита 21.10.2026: снимок сверяется с манифестом, а его базовый замер — отдельно от собственного набора."""
    from cleaner.eval.datasets import file_sha256, write_snapshot

    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    record = {"text": "почта a@x.example", "spans": [{"start": 6, "end": 17, "type": "EMAIL", "entity": 0}]}
    path = write_snapshot(home, "hivetrace", [record], "hivetrace/pii-bench", "abc1234", True)
    assert main(["eval", "--jsonl", str(path), "--layers", "1-3", "--save-baseline"]) == 2
    out = capsys.readouterr().out
    assert "Набор: open:hivetrace; единица подсчёта — сущности после преобразования" in out and "НАБОР:" not in out
    assert "Снимок: hivetrace/pii-bench @ abc1234" in out
    assert "Жёсткий формат и контрольная сумма | 1.000 (1/1); 95%" in out
    assert "Класс QA-3" not in out and "достигнута" not in out
    original = file_sha256(path)
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert main(["eval", "--jsonl", str(path), "--layers", "1-3"]) == 0
    assert "НАБОР: файл не совпадает с манифестом" in capsys.readouterr().out
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    assert set(json.loads(repo.setting("eval.baseline"))["datasets"]) == {"open:hivetrace"}
    source = json.loads(repo.setting("eval.passport"))["open:hivetrace"]["source"]
    assert source["sha256"] == file_sha256(path) != original
    assert source["manifest_status"] == "mismatch"
    repo.conn.close()


def test_eval_json_and_passport_exclude_private_manifest_values(home, monkeypatch, capsys, clock, offline_env):
    from cleaner.eval.datasets import manifest_path, write_snapshot

    key = init(home)
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    record = {"text": "почта a@x.example", "spans": [{"start": 6, "end": 17, "type": "EMAIL", "entity": 0}]}
    path = write_snapshot(home, "private-filename", [record], "internal/set", "private-revision", True)
    manifest = json.loads(manifest_path(path).read_text(encoding="utf-8"))
    manifest_path(path).write_text(json.dumps(manifest | {"comment": "private-note", "converter": ["private-list"]}),
                                   encoding="utf-8")
    capsys.readouterr()
    assert main(["eval", "--jsonl", str(path), "--layers", "1-3", "--json"]) == 2
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert report["version"] == 1 and len(report["fingerprint"]) == 64
    assert report["qa6"]["status"] == "unchecked"
    assert report["layers"]["1-3"]["types"]["EMAIL"]["entities"] == [1, 1]
    repo = open_repo(home / "data" / "cleaner.db", key, clock)
    passport = repo.setting("eval.passport")
    repo.conn.close()
    assert list(json.loads(passport))[0].startswith("open:file-")
    for private in ("private-", "internal/set", "a@x.example"):
        assert private not in raw and private not in passport
