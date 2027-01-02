"""Отпечаток установленного кода: по нему видно, какая версия стоит на сервере. Доставка — git archive, git там нет,
поэтому отпечаток — sha256 исходников всего пакета, как у паспорта качества (eval.runner.code_fingerprint, там — только
ядра). Дата — самого нового файла: git archive ставит файлам время коммита, установщик его сохраняет."""
from __future__ import annotations

import functools
from pathlib import Path

from cleaner.native import rust

PACKAGE = Path(__file__).resolve().parent


Build = rust.Build


def fingerprint(root: Path = PACKAGE) -> Build:
    """Отпечаток исходников и версии ядра не зависит от платформы сборки."""
    return rust.installed_build(root, rust.SOURCE_ID if root == PACKAGE else None)


@functools.cache
def current() -> Build:
    """Отпечаток кода этого процесса: считается один раз — замена файлов под работающей службой его не меняет."""
    return fingerprint()
