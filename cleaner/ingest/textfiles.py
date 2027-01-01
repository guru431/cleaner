"""Кодировка текстовых файлов (FR-2.4): BOM, UTF-16 без метки, UTF-8, Windows-1251 или CP866."""
from __future__ import annotations

from cleaner.native import rust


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
