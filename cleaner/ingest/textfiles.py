"""Кодировка текстовых файлов (FR-2.4): BOM, UTF-16 без метки, UTF-8, Windows-1251 или CP866."""
from __future__ import annotations

import codecs
import re

from cleaner.native import rust

_BOMS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)
_RUSSIAN = re.compile(r"[А-Яа-яЁё]")
_SAMPLE = 4096
_RUSSIAN_WORD = re.compile(r"[А-Яа-яЁё]+")
_VOWELS = frozenset("аеёиоуыэюя")


class NotText(ValueError):
    """Файл не текстовый или его кодировку определить нельзя."""


def decode(data: bytes, *, warnings: set[str] | None = None, encoding: str = "") -> str:
    """Текст файла. NotText — для двоичного файла."""
    try:
        text, warning = rust.decode_text(data, encoding)
    except ValueError as exc:
        raise NotText(str(exc)) from None
    if warning and warnings is not None:
        warnings.add(warning)
    return text
