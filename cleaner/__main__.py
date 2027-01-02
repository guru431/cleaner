"""Командная строка Cleaner (раздел 15 спецификации)."""
from __future__ import annotations

import logging
import os
import sqlite3
import sys
from pathlib import Path
from tempfile import TemporaryDirectory as TemporaryDirectory

from cleaner import config as config, version as version
from cleaner.agent_service import gateway_access as gateway_access
from cleaner.clock import SystemClock as SystemClock
from cleaner.config import Config as Config
from cleaner.core.detect.base import DetectorError
from cleaner.native import rust
from cleaner.storage import crypto, db
from cleaner.storage.repo import Repository
from cleaner.web import auth as auth

CONFIG_ENV = "CLEANER_CONFIG"
_COMMAND_ERRORS = (ValueError, OSError, sqlite3.Error, crypto.CryptoError, db.SchemaError, DetectorError)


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
    """Новый файл с защитой до записи данных. Существующий файл не заменяется."""
    rust.write_private(_windows_private, path, data, durable=durable)


_secret = rust.cli_secret


# Библиотеки моделей не обращаются в интернет (NFR-2, раздел 2 спецификации); на сервере то же задаёт юнит.
OFFLINE = {
    "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
    "DO_NOT_TRACK": "1", "TOKENIZERS_PARALLELISM": "false",
}


# Библиотеки разбора и моделей пишут предупреждения с фрагментами документа («Could not extract chart data: …»
# с текстом ячейки), а журнал службы — systemd: их записи ниже CRITICAL не выводятся (SEC-11).
QUIET_LIBRARIES = (
    "docling", "docling_core", "docling_parse", "docling_ibm_models", "transformers", "gliner",
    "huggingface_hub", "pypdfium2", "PIL",
)


def _exit_now() -> None:
    """Выход без ожидания потоков пулов заданий: обычный выход ждёт каждый поток ThreadPoolExecutor, пока его
    задание не кончится. Журнал сбрасывается здесь: atexit при os._exit не выполняется."""
    logging.shutdown()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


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


def main(argv: list[str] | None = None) -> int:
    return rust.cli_run(sys.modules[__name__], argv)


if __name__ == "__main__":
    sys.exit(main())
