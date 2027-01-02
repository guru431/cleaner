"""Кодировка текстовых файлов (FR-2.4): BOM, UTF-16 без метки, UTF-8, Windows-1251 или CP866."""
from __future__ import annotations

from cleaner.native import rust


class NotText(ValueError):
    """Файл не текстовый или его кодировку определить нельзя."""


decode = rust.decode_text
