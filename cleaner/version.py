"""Отпечаток установленного кода: по нему видно, какая версия стоит на сервере. Доставка — git archive, git там нет,
поэтому отпечаток — sha256 исходников всего пакета, как у паспорта качества (eval.runner.code_fingerprint, там — только
ядра). Дата — самого нового файла: git archive ставит файлам время коммита, установщик его сохраняет."""
from __future__ import annotations

import functools
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cleaner.native import rust

PACKAGE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Build:
    digest: str            # sha256 исходников, переводы строк приведены к LF
    date: str              # ГГГГ-ММ-ДД самого нового файла, UTC

    @property
    def short(self) -> str:
        return self.digest[:12]

    def line(self) -> str:
        return f"Код: {self.short} от {self.date} (sha256 исходников {self.digest})"


def fingerprint(root: Path = PACKAGE) -> Build:
    """Отпечаток исходников и версии ядра не зависит от платформы сборки."""
    digest, newest = rust.source_fingerprint(root, (), rust.SOURCE_ID if root == PACKAGE else None)
    return Build(digest, datetime.fromtimestamp(newest, timezone.utc).date().isoformat())


@functools.cache
def current() -> Build:
    """Отпечаток кода этого процесса: считается один раз — замена файлов под работающей службой его не меняет."""
    return fingerprint()
