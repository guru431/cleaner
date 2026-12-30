"""Командная строка Cleaner (раздел 15 спецификации)."""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import logging
import os
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from datetime import timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from cleaner import config, version
from cleaner.agent_service import CLIENT, gateway_access
from cleaner.clock import SystemClock
from cleaner.config import Config
from cleaner.core.detect.base import DetectorError
from cleaner.native import rust
from cleaner.storage import crypto, db
from cleaner.storage.repo import Repository
from cleaner.web import auth

CONFIG_ENV = "CLEANER_CONFIG"


def _config(args: argparse.Namespace) -> Config:
    """--config, иначе $CLEANER_CONFIG, иначе настройки по умолчанию (разработка: 127.0.0.1, каталог data)."""
    path = args.config or os.environ.get(CONFIG_ENV)
    return config.load(Path(path)) if path else Config()


def _windows_private(path: Path) -> int:
    """Создать файл сразу с защищённой DACL владельца и вернуть файловый дескриптор."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]

    security = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = security.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    convert.restype = wintypes.BOOL
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SecurityAttributes),
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    descriptor = ctypes.c_void_p()
    if not convert("D:P(A;;FA;;;OW)", 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = create(str(path), 0x40000000, 0, ctypes.byref(attrs), 1, 0x80, None)  # GENERIC_WRITE, CREATE_NEW
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.LocalFree(descriptor)
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        path.unlink(missing_ok=True)
        raise


def _write_private(path: Path, data: bytes, *, durable: bool = False) -> None:
    """Новый файл: POSIX 0600, Windows — защищённая ACL владельца до записи данных.
    Существующий не перезаписывается (FileExistsError)."""
    fd = _windows_private(path) if os.name == "nt" else os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            if durable:
                handle.flush()
                os.fsync(handle.fileno())
        if durable and os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    except BaseException:
        with suppress(OSError):
            path.unlink()
        raise


def _secret(path: str | None, prompt: str) -> str:
    """Пароль: первая строка файла или ввод с клавиатуры дважды."""
    if path:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
        return lines[0] if lines else ""
    first = getpass.getpass(prompt)
    if getpass.getpass("Ещё раз: ") != first:
        raise ValueError("пароли не совпадают")
    return first


@contextmanager
def _repository(cfg: Config, master: bytes | None = None, create: bool = False) -> Iterator[Repository]:
    if not create and not cfg.db_path.exists():
        raise ValueError(f"базы нет: {cfg.db_path}; сначала выполните init")
    key = master if master is not None else crypto.master_key_from_env()
    clock = SystemClock()
    global_key = None
    if not create:
        with closing(db.connect(cfg.db_path, read_only=True)) as existing:
            if db.schema_version(existing) == 0:
                raise db.SchemaError("база пуста или не инициализирована; проверьте путь или восстановите копию")
            global_key = Repository(existing, key, clock, read_only=True).global_key
    conn = db.connect(cfg.db_path)
    try:
        db.migrate(conn, global_key=global_key)
        yield Repository(conn, key, clock, create_key=create)
    finally:
        conn.close()


@contextmanager
def _service_lock(cfg: Config, busy: str) -> Iterator[None]:
    """Замок службы: файл cleaner.db.lock рядом с базой под исключительной блокировкой ОС — у serve на всё время работы,
    у key rotate на время смены. Блокировки SQLite этого не дают: простаивающее соединение службы не держит их и не
    мешает ни транзакции смены, ни усечению WAL, а служба, держащая прежний ключ в памяти, обёртывала бы им ключи новых
    чатов. Блокировку снимает и завершение процесса; занята — ValueError(busy). Файл не удаляется: удаление замка
    между открытием и блокировкой у другого процесса дало бы два замка."""
    if not cfg.db_path.exists():
        raise ValueError(f"базы нет: {cfg.db_path}; сначала выполните init")
    fd = os.open(f"{cfg.db_path}.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ValueError(busy) from None
        try:
            yield
        finally:
            if os.name == "nt":
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)        # сразу, а не когда ОС освободит замок закрытого файла
    finally:
        os.close(fd)


# Библиотеки моделей не обращаются в интернет (NFR-2, раздел 2 спецификации); на сервере то же задаёт юнит.
OFFLINE = {
    "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
    "DO_NOT_TRACK": "1", "TOKENIZERS_PARALLELISM": "false",
}


def _offline() -> None:
    """До первого импорта библиотек моделей: они читают переменные при импорте."""
    os.environ.update(OFFLINE)


# Библиотеки разбора и моделей пишут предупреждения с фрагментами документа («Could not extract chart data: …»
# с текстом ячейки), а журнал службы — systemd: их записи ниже CRITICAL не выводятся (SEC-11).
QUIET_LIBRARIES = (
    "docling", "docling_core", "docling_parse", "docling_ibm_models", "transformers", "gliner",
    "huggingface_hub", "pypdfium2", "PIL",
)


def _quiet_libraries() -> None:
    for name in QUIET_LIBRARIES:
        logging.getLogger(name).setLevel(logging.CRITICAL)


def _exit_now() -> None:
    """Выход без ожидания потоков пулов заданий: обычный выход ждёт каждый поток ThreadPoolExecutor, пока его
    задание не кончится. Журнал сбрасывается здесь: atexit при os._exit не выполняется."""
    logging.shutdown()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


def cmd_init(args: argparse.Namespace) -> int:
    cfg, env_file = _config(args), Path(args.env_file)
    if cfg.db_path.exists():
        raise ValueError(f"база уже есть: {cfg.db_path}")
    if env_file.exists():
        raise ValueError(f"файл ключа уже есть: {env_file}")
    login = auth.local_login(args.admin)
    password_hash = auth.hash_password(_secret(args.password_file, f"Пароль администратора {login}: "))
    cfg.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = crypto.new_key()
    _write_private(cfg.db_path, b"")     # резервирует общий путь даже при разных --env-file
    sidecars = _sqlite_sidecars(cfg.db_path)
    opened_database = False
    wrote_key = False
    try:
        if any(path.exists() or path.is_symlink() for path in sidecars):
            raise ValueError(f"рядом с {cfg.db_path} уже есть журнал SQLite; проверьте его перед init")
        _write_private(env_file, f"{crypto.key_line(key)}\n".encode("ascii"), durable=True)
        wrote_key = True
        opened_database = True
        with _repository(cfg, key, create=True) as repo:
            user_id = repo.create_local_user(login, password_hash, "admin")
            repo.audit("user_created", target=user_id, role="admin", by="init")
    except BaseException:
        # База не создана — не остаётся ни её, ни ключа (оба файла создал этот вызов, данных в базе нет): иначе повторный
        # init упирался бы в «файл ключа уже есть».
        paths = (cfg.db_path, *sidecars) if opened_database else (cfg.db_path,)
        if wrote_key:
            paths += (env_file,)
        for path in paths:
            with suppress(OSError):
                path.unlink(missing_ok=True)
        raise
    print(f"База создана: {cfg.db_path}")
    print(f"Главный ключ записан в {env_file}. Сохраните копию: python -m cleaner key export <файл>")
    return 0


def _egress_targets(repo: Repository) -> list[tuple[str, int]]:
    """Узлы, к которым службе можно: локальный шлюз (и распознавание на нём), все настроенные подключения, подписки
    действующих ключей шлюза. Читается из базы при каждой проверке сторожа: правка настроек действует сразу.
    Выключенное подключение — тоже: «Проверить» на странице подключений администратор запускает и для него, а адрес
    задал он сам; отправку по выключенному подключению закрывает служба (_connection), а не сторож."""
    from cleaner.agent_service import SUBSCRIPTIONS
    from cleaner.engines import local_settings
    from cleaner.egress.studio_oidc import ISSUER_ENV

    urls = [local_settings(repo).url, *(provider.base_url for provider in repo.providers())]
    used = {key.upstream for key in repo.api_keys() if not key.disabled}
    urls += [url for access, (_, url) in SUBSCRIPTIONS.items() if access in used]
    if issuer := os.environ.get(ISSUER_ENV):
        urls.append(issuer)
    targets = []
    for url in urls:
        try:
            parts = urlsplit(url)
            if parts.hostname:
                targets.append((parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)))
        except ValueError:
            continue
    return targets


def _guard_network(repo: Repository) -> None:
    """Сторож выхода в сеть (egress.watch) — только в процессе службы: снять его нельзя, тесты подменяют эту функцию."""
    from cleaner.egress import watch

    def report(kind: str, port: object, origin: str) -> None:
        repo.audit("egress_refused", kind=kind, port=port, origin=origin)

    watch.install(watch.Watch(lambda: _egress_targets(repo), report))


def cmd_serve(args: argparse.Namespace) -> int:
    _offline()
    _quiet_libraries()
    import uvicorn

    from cleaner.egress.studio_oidc import StudioOIDC
    from cleaner.engines import Engines
    from cleaner.web.app import create_app

    cfg = _config(args)
    config.check_transport(cfg)
    studio_oidc = StudioOIDC.from_env()
    if studio_oidc is not None and not cfg.tls_cert:
        raise ValueError("для входа через Студию включите HTTPS в Cleaner")
    busy = "база занята: работает другая служба или смена главного ключа (key rotate)"
    with _service_lock(cfg, busy), _repository(cfg) as repo:
        # Отпечаток считается до работы: замена файлов под службой его не меняет. Строку журнала службы сверяет с
        # кодом на диске check-cleaner.sh.
        build = version.current()
        repo.audit("service_started", code=build.digest, date=build.date)
        print(f"Cleaner: служба запущена. {build.line()}", file=sys.stderr, flush=True)
        _guard_network(repo)
        app = create_app(
            repo, SystemClock(), secure_cookies=bool(cfg.tls_cert), max_text_chars=cfg.max_text_chars,
            tz=timezone(timedelta(hours=cfg.utc_offset_hours)),
            engines=Engines(repo, cfg.models_dir, max_text_chars=cfg.max_text_chars, max_file_mb=cfg.max_file_mb),
            max_file_mb=cfg.max_file_mb, cert_file=cfg.tls_cert, studio_oidc=studio_oidc,
            client_networks=os.environ.get("CLIENTS"), host_ip=cfg.host,
        )
        # Журнал доступа выключен: в строке запроса бывает поиск по названиям чатов (SEC-11). Открытый поток ответа
        # облака (события сервера) не держит остановку: через 5 с соединения рвутся, и lifespan сохраняет идущие
        # ответы неполными, а не systemd убивает процесс через 90 с с потерей полученного.
        uvicorn.run(
            app, host=cfg.host, port=cfg.port, ssl_certfile=cfg.tls_cert or None, ssl_keyfile=cfg.tls_key or None,
            access_log=False, server_header=False, proxy_headers=False, timeout_graceful_shutdown=5,
        )
        if app.state.unfinished_jobs:
            # До завершения процесса потоки могут обращаться к SQLite. Не закрывать соединение под ними.
            _exit_now()
    return 0


def cmd_user(args: argparse.Namespace) -> int:
    with _repository(_config(args)) as repo:
        if args.action == "add":
            login = auth.local_login(args.login)
            password_hash = auth.hash_password(_secret(args.password_file, f"Пароль {login}: "))
            role = args.role or "user"
            user_id = repo.create_local_user(login, password_hash, role)
            repo.audit("user_created", target=user_id, role=role, by="cli")
            return 0
        user = repo.user_by_login(args.login)
        if user is None:
            raise ValueError(f"нет пользователя {args.login}")
        if args.action == "role":
            if args.role is None:
                raise ValueError("укажите роль: --role admin|user")
            if not repo.set_role(user.id, args.role):
                raise ValueError(f"{args.login} — последний активный администратор: сначала назначьте другого")
            repo.audit("user_role_changed", target=user.id, role=args.role, by="cli")
        elif args.action == "disable":
            if not repo.set_disabled(user.id, True):
                raise ValueError(f"{args.login} — последний активный администратор: сначала назначьте другого")
            repo.audit("user_disabled", target=user.id, by="cli")
        else:
            if user.auth_source == "studio":
                raise ValueError("Пароль этой учётной записи меняется в Студии")
            password_hash = auth.hash_password(_secret(args.password_file, f"Новый пароль {args.login}: "))
            if not repo.set_password(user.id, password_hash):
                raise ValueError(f"нет пользователя {args.login}")
            repo.audit("password_changed", target=user.id, by="cli")
    return 0


def cmd_apikey(args: argparse.Namespace) -> int:
    """Ключи доступа программ (FR-13.1) для проектов, которые заводятся сценарием. add печатает только ключ, одной
    строкой и один раз; --provider (и --model) — ключ шлюза агентов к подключению, --subscription claude|chatgpt — по
    подписке, --client — ключ Studio с адресом провайдера в запросе (оба — только администратору), с теми же
    проверками, что у страницы «Ключи». list — строка на ключ: id, логин, имя, последние четыре знака,
    active | disabled, доступ (provider:<id>, claude-subscription, chatgpt-subscription, client или -)."""
    with _repository(_config(args)) as repo:
        if args.action == "add":
            user = repo.user_by_login(args.target)
            if user is None:
                raise ValueError(f"нет пользователя {args.target}")
            name = auth.api_key_name(args.name or "")
            if sum(map(bool, (args.provider, args.subscription, args.client))) > 1:
                raise ValueError("--provider, --subscription и --client вместе не задаются: у ключа один доступ к модели")
            access = CLIENT if args.client else f"{args.subscription}-subscription" if args.subscription else args.provider
            upstream, models = (
                gateway_access(repo, access, tuple(args.model), admin=user.role == "admin") if access else (None, ())
            )
            key = auth.new_api_key()
            key_id = repo.add_api_key(user.id, name, auth.token_hash(key), key[-4:], upstream, models)
            repo.audit("key_created", id=key_id, owner=user.id, by="cli")
            print(key)
        elif args.action == "list":
            logins = {user.id: user.login for user in repo.users()}
            for key in repo.api_keys():
                state = "disabled" if key.disabled else "active"
                print("\t".join((key.id, logins.get(key.user_id, "?"), key.name, f"…{key.tail}", state, key.upstream or "-")))
        else:
            key = repo.api_key(args.target)
            if key is None or not repo.disable_api_key(key.id):
                raise ValueError(f"нет ключа {args.target}")
            repo.audit("key_disabled", id=key.id, owner=key.user_id, by="cli")
    return 0


def _database_keys(conn: sqlite3.Connection, master: bytes) -> tuple[bytes, Iterator[tuple[str, bytes]]]:
    row = conn.execute("SELECT value FROM settings WHERE key = 'global_dek'").fetchone()
    if row is None:
        raise ValueError("в базе нет обёртки общего ключа")
    global_key = crypto.unseal(master, base64.b64decode(row[0], validate=True), "global-dek")

    def chats() -> Iterator[tuple[str, bytes]]:
        for chat_id, wrapped in conn.execute("SELECT id, dek_wrapped FROM chats"):
            if not isinstance(wrapped, bytes):
                raise crypto.CryptoError("повреждена обёртка ключа чата")
            yield chat_id, crypto.unseal(master, wrapped, f"chat-dek:{chat_id}")

    return global_key, chats()


def _check_database_key(conn: sqlite3.Connection, master: bytes) -> int:
    if rust is not None:
        return rust.storage.check_database_key(conn, master)
    return sum(1 for _ in _database_keys(conn, master)[1])


def _check_live_database_key(path: Path, master: bytes) -> int:
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("BEGIN")
        return _check_database_key(conn, master)


def _rotate_key(args: argparse.Namespace) -> int:
    """Новый главный ключ: сначала в новый файл окружения (базу, перешифрованную ключом, которого нигде нет, не открыть),
    затем перешифровка обёрток одной транзакцией. Новый файл удаляется только после проверки прежнего ключа.
    Службу на время смены останавливают: она держит прежний ключ в памяти (docs/deployment.md). Работает — отказ до
    создания файла (замок службы); пока идёт смена, служба не стартует."""
    if not args.env_file:
        raise ValueError("для rotate укажите --env-file: новый файл для нового ключа")
    cfg = _config(args)
    busy = "служба работает: остановите её (systemctl stop cleaner.service) — она держит прежний ключ в памяти"
    with _service_lock(cfg, busy):
        env_file, key = Path(args.env_file), crypto.new_key()
        old_key = crypto.master_key_from_env()
        written = False
        committed = False
        audit_failed = False
        wal = "busy"
        try:
            with _repository(cfg, old_key) as repo:
                _write_private(env_file, f"{crypto.key_line(key)}\n".encode("ascii"), durable=True)
                written = True
                chats = repo.rotate_master(key)
                committed = True
                try:
                    wal = repo.truncate_wal()
                except sqlite3.Error:
                    wal = "busy"
                try:
                    repo.audit("master_key_rotated", chats=chats, wal=wal, by="cli")
                except sqlite3.Error:
                    audit_failed = True
        except BaseException:
            if written and not committed:
                # После выхода из прежнего соединения читаем фактически зафиксированные обёртки.
                with suppress(OSError, ValueError, sqlite3.Error, crypto.CryptoError):
                    _check_live_database_key(cfg.db_path, old_key)
                    env_file.unlink()
                if env_file.exists():
                    print(f"Проверьте, какой ключ открывает базу. Новый ключ сохранён в {env_file}.", file=sys.stderr)
            raise
    truncated = wal == "truncated"
    print(f"Главный ключ сменён: новый — в {env_file}, прежний базу больше не открывает. Ключей чатов: {chats}.")
    print("Подставьте его в окружение службы и выгрузите заново: python -m cleaner key export <файл>")
    if audit_failed:
        print("ошибка: ключ уже сменён, но аудит смены записать не удалось", file=sys.stderr)
    if not truncated:
        print(
            "ошибка: журнал WAL не усечён — базу держит другое соединение (backup, eval), и прежние обёртки "
            "ключей остаются в cleaner.db-wal до контрольной точки. Освободите базу и выполните key checkpoint "
            "с новым ключом в окружении.", file=sys.stderr,
        )
    return 2 if not truncated or audit_failed else 0


def cmd_key(args: argparse.Namespace) -> int:
    if args.action == "rotate":
        return _rotate_key(args)
    if args.action == "check":
        count = _check_live_database_key(_config(args).db_path, crypto.master_key_from_env())
        print(f"Главный ключ проверен: обёрток ключей чатов {count}.")
        return 0
    if args.action == "checkpoint":
        cfg = _config(args)
        with _service_lock(cfg, "остановите службу перед обслуживанием WAL"), _repository(cfg) as repo:
            if repo.truncate_wal() != "truncated":
                raise ValueError("журнал WAL занят: закройте другие соединения с базой")
            repo.audit("master_key_checkpoint", wal="truncated", by="cli")
        return 0
    if not args.file:
        raise ValueError(f"для {args.action} укажите файл ключа")
    passphrase = _secret(args.passphrase_file, "Пароль файла ключа: ")
    if args.action == "export":
        if len(passphrase) < auth.MIN_PASSWORD:
            raise ValueError(f"пароль файла ключа короче {auth.MIN_PASSWORD} знаков")
        _write_private(Path(args.file), crypto.export_key(crypto.master_key_from_env(), passphrase), durable=True)
        return 0
    if not args.env_file:
        raise ValueError("для import укажите --env-file")
    key = crypto.import_key(Path(args.file).read_bytes(), passphrase)
    _write_private(Path(args.env_file), f"{crypto.key_line(key)}\n".encode("ascii"), durable=True)
    return 0


def _sqlite_sidecars(path: Path) -> tuple[Path, ...]:
    return tuple(Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal"))


def _has_sqlite_sidecars(path: Path) -> bool:
    return any(file.exists() or file.is_symlink() for file in _sqlite_sidecars(path))


def _open_backup(path: Path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True))


def cmd_backup(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"файл уже есть: {target}")
    if _has_sqlite_sidecars(target):
        raise ValueError("рядом с назначением уже есть журнал SQLite: выберите другой путь")
    key = crypto.master_key_from_env()
    with TemporaryDirectory(prefix=".cleaner-backup-", dir=target.parent) as directory:
        staged = Path(directory) / "backup.db"
        _write_private(staged, b"")         # права 0600 — до того, как в файл попадут данные
        source = _config(args).db_path.resolve()
        if not source.is_file():
            raise ValueError(f"базы нет: {source}; сначала выполните init")
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as origin:
            db.backup(origin, staged)
        try:
            with _open_backup(staged) as conn:
                _check_database_key(conn, key)
        except crypto.CryptoError:
            raise ValueError("ключ копии изменился или повреждён: проверьте главный ключ и повторите backup") from None
        if _has_sqlite_sidecars(target):
            raise ValueError("рядом с назначением появился журнал SQLite: выберите другой путь")
        if os.name == "nt":
            staged.rename(target)          # на Windows rename отклоняет существующее назначение
        else:
            os.link(staged, target)        # атомарная публикация без замены чужого файла
    print(f"Копия: {target}. Главный ключ в копию не входит.")
    return 0


def cmd_backup_verify(args: argparse.Namespace) -> int:
    args.checks = {}
    target = Path(args.target).resolve()
    if not target.is_file() or _has_sqlite_sidecars(target):
        raise ValueError("укажите отдельный файл, созданный командой backup")
    key = crypto.import_key(Path(args.key_file).read_bytes(), _secret(args.passphrase_file, "Пароль файла ключа: "))
    args.checks["key_file"] = True
    checked = None
    with _open_backup(target) as conn:
        if rust is not None:
            from collections import Counter

            version, count, fields = rust.storage.verify_backup(conn, key, db.SCHEMA_VERSION, args.checks, args.full)
            if fields is not None:
                checked = Counter(fields)
        else:
            if (conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                    or conn.execute("PRAGMA foreign_key_check").fetchone()):
                raise ValueError("проверка целостности копии не пройдена")
            args.checks["integrity"] = True
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if not 1 <= version <= db.SCHEMA_VERSION:
                raise ValueError(f"неподдерживаемая версия схемы копии: {version}")
            args.checks["schema"] = True
            if args.full:
                db.verify_structure(conn, version)
                args.checks["structure"] = True
            global_key, chat_keys = _database_keys(conn, key)
            if args.full:
                from cleaner.storage.backup import verify_content

                chats = dict(chat_keys)
                args.checks["keys"] = True
                checked = verify_content(conn, version, global_key, chats)
                count = len(chats)
            else:
                count = sum(1 for _ in chat_keys)
                args.checks["keys"] = True
    if getattr(args, "json", False):
        print(json.dumps({"version": 1, "ok": True, "schema": version, "chats": count, "restore_rehearsal": False,
                          "checks": args.checks | {"content": True if args.full else None},
                          "fields": dict(checked or {}), "total": checked.total() if checked is not None else 0}))
        return 0
    if checked is not None:
        for field, field_count in sorted(checked.items()):
            print(f"{field}: {field_count}")
        print(f"Проверено зашифрованных полей: {checked.total()}.")
    print(f"Копия проверена: версия схемы {version}, обёрток ключей чатов {count}.")
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    from cleaner import models

    cfg = _config(args)
    specs = [spec for spec in models.SPECS if args.only in (None, spec.directory)]
    if args.action == "download":
        with models.download_cache(cfg.models_dir):
            for spec in specs:
                print(f"проверка или загрузка {spec.directory} ({spec.source} @ {spec.revision()})…")
                print(f"готово: {models.install(cfg.models_dir, spec)}")
        return 0
    failures = 0
    for spec in specs:
        problems = models.verify(cfg.models_dir, spec)
        print(f"{spec.directory}: {'OK' if not problems else '; '.join(problems)}")
        failures += bool(problems)
    return 1 if failures else 0


def cmd_eval(args: argparse.Namespace) -> int:
    """FR-12.5: полнота и точность по типам на эталонном наборе или наборе JSONL; QA-5 — по слоям, QA-6 — сравнение.

    Код выхода: 1 — полнота упала, 2 — QA-6 не проверена (сопоставимого базового замера нет), 0 — ни один класс не упал."""
    _offline()
    from cleaner.engines import Engines
    from cleaner.eval import datasets, runner

    cfg = _config(args)
    if args.require_targets and (args.jsonl or args.partition != "control"):
        raise ValueError("--require-targets требует --partition control")
    with _repository(cfg) as repo:
        unit, source = runner.UNIT_GOLD, None
        if args.jsonl:
            path = Path(args.jsonl)
            name, data, source = datasets.read_snapshot(path)
            if not args.json:
                for problem in source["warnings"]:
                    print(f"НАБОР: {problem}")
            dataset = runner.OPEN_PREFIX + (name or runner.file_label(path, repo.global_key))
            verified = source["manifest_status"] == "match" and source.get("converter") == datasets.CONVERTER
            unit = runner.UNIT_OPEN if verified else runner.UNIT_FILE
            examples = runner.jsonl_examples(path, data=data)
        else:
            purpose = args.partition
            dataset = f"gold:{purpose}" if purpose else runner.GOLD
            examples = runner.gold_examples(repo, purpose)
        if args.require_targets and not examples:
            failure = "контрольный набор пуст"
            if args.json:
                print(json.dumps(runner.json_report(None, runner.Comparison(), [failure], targets=True, saved=False),
                                 ensure_ascii=False))
            else:
                print(f"QA-3: {failure}.", file=sys.stderr)
            return 3
        if not examples:
            raise ValueError("эталонный набор пуст: примеры сохраняются кнопкой «Сохранить как эталон» на экране проверки")
        done = runner.measure(repo, dataset, examples, args.layers, Engines(repo, cfg.models_dir), cfg.models_dir, unit, source)
        failures = runner.target_failures(done.results) if args.require_targets else []
        saving = (args.save_baseline or args.replace_baseline) and not failures
        comparison = runner.save_baseline(
            repo, dataset, done.results, done.fingerprint, done.examples, replace=args.replace_baseline,
        ) if saving else done.comparison
        if args.json:
            saved = saving and (args.replace_baseline or not (comparison.drops or comparison.replace))
            print(json.dumps(runner.json_report(done, comparison, failures, targets=args.require_targets, saved=saved),
                             ensure_ascii=False))
            return 3 if failures else 1 if comparison.drops else 2 if comparison.unchecked else 0
        print(f"Набор: {dataset}; единица подсчёта — {unit}")
        if source:
            print(f"Снимок: {source.get('source') or 'файл JSONL'} @ {source.get('revision') or '—'}, sha256 {source['sha256']}")
        print(runner.format_results(done.results, done.examples, dataset=dataset, transitions=done.transitions))
        print()
        for line in comparison.lines():
            print(line)
        if failures:
            for failure in failures:
                print(f"QA-3: {failure}", file=sys.stderr)
            return 3
        if saving:
            if comparison.drops and not args.replace_baseline:
                print("Замер не сохранён как базовый: полнота упала.")
            elif comparison.replace and not args.replace_baseline:
                print(
                    f"Замер не сохранён как базовый: у слоёв {', '.join(comparison.replace)} базовый замер снят на другом "
                    "наборе или в прежнем формате. Принять новый замер — явным решением, ключом --replace-baseline."
                )
            else:
                print(f"Замер сохранён как базовый для слоёв {', '.join(done.results)} (QA-6).")
                for key, label in (("saved", "Добавлены"), ("replaced", "Заменены"),
                                   ("retained", "Сохранены прежние"), ("excluded", "Исключены из сравнения")):
                    print(label, ", ".join(comparison.updates[key]) or "—")
    return 1 if comparison.drops else 2 if comparison.unchecked else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cleaner", description="Очистка данных перед облачными LLM")
    parser.add_argument("--config", help=f"путь к cleaner.toml; по умолчанию ${CONFIG_ENV}")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="создать базу, главный ключ и первого администратора")
    init.add_argument("--admin", required=True, help="логин администратора")
    init.add_argument("--env-file", required=True, help="новый файл для главного ключа (файл окружения службы)")
    init.add_argument("--password-file", help="пароль администратора — первой строкой файла")

    commands.add_parser("serve", help="запустить службу")

    user = commands.add_parser("user", help="учётные записи")
    user.add_argument("action", choices=("add", "disable", "passwd", "role"))
    user.add_argument("login")
    user.add_argument("--role", choices=("admin", "user"), help="add — по умолчанию user; role — обязательна")
    user.add_argument("--password-file", help="пароль — первой строкой файла")

    apikey = commands.add_parser("apikey", help="ключи доступа программ к /api/v1")
    apikey.add_argument("action", choices=("add", "list", "disable"))
    apikey.add_argument("target", nargs="?", default="", help="add: логин владельца ключа; disable: id ключа из list")
    apikey.add_argument("--name", help="add: для какой программы ключ")
    apikey.add_argument("--provider", default="", help="add: id подключения — ключ шлюза агентов к его модели")
    apikey.add_argument(
        "--subscription", choices=("claude", "chatgpt"), help="add: ключ шлюза по подписке агента — только администратору",
    )
    apikey.add_argument(
        "--client", action="store_true", help="add: ключ Studio, адрес провайдера — в запросе; только администратору",
    )
    apikey.add_argument("--model", action="append", default=[], help="add: разрешённая модель подключения или подписки (можно несколько; нет — все)")

    key = commands.add_parser("key", help="выгрузка, загрузка и смена главного ключа")
    key.add_argument("action", choices=("export", "import", "rotate", "check", "checkpoint"))
    key.add_argument("file", nargs="?", default="", help="export, import: файл ключа, защищённый паролем")
    key.add_argument("--passphrase-file", help="пароль файла ключа — первой строкой файла")
    key.add_argument("--env-file", help="для import и rotate: новый файл окружения для ключа")

    backup = commands.add_parser("backup", help="копия базы без остановки службы")
    backup.add_argument("target", help="новый файл копии")
    verify_backup = commands.add_parser("backup-verify", help="проверить отдельную копию базы и выгрузку её ключа")
    verify_backup.add_argument("target", help="файл копии")
    verify_backup.add_argument("--key-file", required=True, help="файл, созданный командой key export")
    verify_backup.add_argument("--passphrase-file", help="пароль файла ключа — первой строкой файла")
    verify_backup.add_argument("--json", action="store_true", help="счётчики проверки без путей и данных")
    verify_backup.add_argument("--full", action="store_true", help="проверить расшифровку всех зашифрованных полей")

    commands.add_parser("verify", help="самопроверка очистки и восстановления на подложенных значениях")

    models = commands.add_parser("models", help="модели слоя 4 и разбора документов: загрузка (нужен интернет) и сверка")
    models.add_argument("action", choices=("download", "verify"))
    models.add_argument("--only", choices=("rubert-base-pii-ner", "gliner-pii-base-v1.0", "docling"))

    evaluate = commands.add_parser("eval", help="измерение качества на эталонном наборе (FR-12.5)")
    evaluate.add_argument("--layers", nargs="+", choices=("1-3", "1-4", "1-5"), default=["1-3", "1-4"])
    evaluate.add_argument("--jsonl", help="вместо эталонного набора — файл JSONL (открытые наборы, QA-4)")
    evaluate.add_argument("--json", action="store_true", help="вывести счётчики и результаты проверок как JSON")
    evaluate.add_argument("--partition", choices=("tuning", "control"), default="", help="собственный набор: настройка или независимый контроль; отдельный baseline")
    evaluate.add_argument("--require-targets", action="store_true", help="для --partition control: код 3 при недостигнутой цели QA-3")
    evaluate.add_argument(
        "--save-baseline", action="store_true",
        help="сохранить замер как базовый для измеренных слоёв, если полнота не упала и набор тот же",
    )
    evaluate.add_argument(
        "--replace-baseline", action="store_true",
        help="сохранить как базовый и при другом наборе или упавшей полноте — явное решение (QA-3, QA-6)",
    )

    args = parser.parse_args(argv)
    if args.command == "verify":
        from cleaner import selfcheck

        print(version.current().line())          # первой строкой: последнюю check-cleaner.sh берёт как итог
        return selfcheck.run(print)
    handlers = {
        "init": cmd_init, "serve": cmd_serve, "user": cmd_user, "key": cmd_key, "backup": cmd_backup, "models": cmd_models,
        "eval": cmd_eval, "apikey": cmd_apikey, "backup-verify": cmd_backup_verify,
    }
    try:
        return handlers[args.command](args)
    except (ValueError, OSError, sqlite3.Error, crypto.CryptoError, db.SchemaError, DetectorError) as exc:
        if args.command == "backup-verify" and args.json:
            print(json.dumps({"version": 1, "ok": False, "checks": args.checks, "restore_rehearsal": False}))
            return 1
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
