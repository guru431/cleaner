"""Командная строка Cleaner (раздел 15 спецификации)."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from pathlib import Path
from tempfile import TemporaryDirectory as TemporaryDirectory

from cleaner import config, version
from cleaner.agent_service import gateway_access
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
    return rust.init_command(sys.modules[__name__], args)


def _egress_targets(repo: Repository) -> list[tuple[str, int]]:
    """Узлы, к которым службе можно: локальный шлюз (и распознавание на нём), все настроенные подключения, подписки
    действующих ключей шлюза. Читается из базы при каждой проверке сторожа: правка настроек действует сразу.
    Выключенное подключение — тоже: «Проверить» на странице подключений администратор запускает и для него, а адрес
    задал он сам; отправку по выключенному подключению закрывает служба (_connection), а не сторож."""
    from cleaner.agent_service import SUBSCRIPTIONS
    from cleaner.engines import local_settings
    from cleaner.egress.studio_oidc import ISSUER_ENV

    return rust.server_targets(repo, local_settings(repo).url, SUBSCRIPTIONS, os.environ.get(ISSUER_ENV))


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
        rust.serve_command(sys.modules[__name__], cfg, repo, studio_oidc, Engines, create_app, uvicorn.run)
    return 0


def cmd_user(args: argparse.Namespace) -> int:
    with _repository(_config(args)) as repo:
        rust.user_command(repo, args, auth, _secret)
    return 0


def cmd_apikey(args: argparse.Namespace) -> int:
    """Ключи доступа программ (FR-13.1) для проектов, которые заводятся сценарием. add печатает только ключ, одной
    строкой и один раз; --provider (и --model) — ключ шлюза агентов к подключению, --subscription claude|chatgpt — по
    подписке, --client — ключ Studio с адресом провайдера в запросе (оба — только администратору), с теми же
    проверками, что у страницы «Ключи». list — строка на ключ: id, логин, имя, последние четыре знака,
    active | disabled, доступ (provider:<id>, claude-subscription, chatgpt-subscription, client или -)."""
    with _repository(_config(args)) as repo:
        for line in rust.key_command(repo, args, auth, gateway_access):
            print(line)
    return 0


def _check_database_key(conn: sqlite3.Connection, master: bytes) -> int:
    return rust.storage.check_database_key(conn, master)


def _check_live_database_key(path: Path, master: bytes) -> int:
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("BEGIN")
        return _check_database_key(conn, master)


def cmd_key(args: argparse.Namespace) -> int:
    return rust.master_command(sys.modules[__name__], args)


def _copy_live_database(source: Path, staged: Path) -> None:
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as origin:
        db.backup(origin, staged)


def _publish_backup(staged: Path, target: Path) -> None:
    """Атомарная публикация без замены чужого файла."""
    if os.name == "nt":
        staged.rename(target)
    else:
        os.link(staged, target)


def _open_backup(path: Path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True))


def cmd_backup(args: argparse.Namespace) -> int:
    return rust.backup_command(sys.modules[__name__], args)


def cmd_backup_verify(args: argparse.Namespace) -> int:
    return rust.verify_backup_command(sys.modules[__name__], args)


def cmd_models(args: argparse.Namespace) -> int:
    from cleaner import models

    return rust.models_command(args, _config(args).models_dir, models)


def cmd_eval(args: argparse.Namespace) -> int:
    """FR-12.5: полнота и точность по типам на эталонном наборе или наборе JSONL; QA-5 — по слоям, QA-6 — сравнение.

    Код выхода: 1 — полнота упала, 2 — QA-6 не проверена (сопоставимого базового замера нет), 0 — ни один класс не упал."""
    _offline()
    from cleaner.engines import Engines

    cfg = _config(args)
    if args.require_targets and (args.jsonl or args.partition != "control"):
        raise ValueError("--require-targets требует --partition control")
    with _repository(cfg) as repo:
        return rust.eval_command(args, repo, cfg.models_dir, Engines, print, sys.stderr)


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
