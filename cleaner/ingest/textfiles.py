"""Кодировка текстовых файлов (FR-2.4): BOM, UTF-16 без метки, UTF-8, Windows-1251 или CP866."""
from __future__ import annotations

import codecs
import re
from unicodedata import category

from cleaner.native import rust

_BOMS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)
_RUSSIAN = re.compile(r"[А-Яа-яЁё]")
_SAMPLE = 4096
ENCODINGS = frozenset({"utf-8", "cp1251", "cp866"})
_RUSSIAN_WORD = re.compile(r"[А-Яа-яЁё]+")
_VOWELS = frozenset("аеёиоуыэюя")


class NotText(ValueError):
    """Файл не текстовый или его кодировку определить нельзя."""


def _utf16_without_bom(data: bytes) -> str | None:
    """В UTF-16 без метки хотя бы половина старших байтов — 0x00 у латиницы или 0x04 у кириллицы; в тексте
    других кодировок этих байтов нет. Остальные старшие байты не перечисляются: рамки «─», «✓», «≥» и греческие
    буквы тоже бывают в выгрузках. Двоичный файл отсеивает decode — строгое декодирование и доля печатных знаков."""
    sample = data[:_SAMPLE]
    if len(sample) < 6 or len(sample) % 2:
        return None
    counts = [(high.count(0x00) + high.count(0x04), codec)
              for codec, high in (("utf-16-le", sample[1::2]), ("utf-16-be", sample[0::2]))]
    for count, codec in sorted(counts, key=lambda pair: pair[0], reverse=True):
        if count * 4 < len(sample):
            break
        try:
            text = data.decode(codec)
        except UnicodeDecodeError:
            continue
        if _printable(text):
            return text
    return None


def _printable(text: str) -> bool:
    sample = text[:_SAMPLE]
    return "\x00" not in text and sum(
        ch.isprintable() or ch in "\r\n\t\v\f\x1b" or category(ch) == "Zs" for ch in sample
    ) >= 0.95 * len(sample)


def _checked(text: str) -> str:
    if not _printable(text):
        raise NotText("это двоичный файл")
    return text


def _russian_share(text: str) -> float:
    rare = [ch for ch in text if ord(ch) > 127 and not ch.isspace()]
    return sum(1 for ch in rare if _RUSSIAN.match(ch)) / len(rare) if rare else 1.0


def decode(data: bytes, *, warnings: set[str] | None = None, encoding: str = "") -> str:
    """Текст файла. NotText — для двоичного файла."""
    if rust is not None:
        try:
            text, warning = rust.decode_text(data, encoding)
        except ValueError as exc:
            raise NotText(str(exc)) from None
        if warning and warnings is not None:
            warnings.add(warning)
        return text
    if encoding and encoding not in ENCODINGS:
        raise NotText("неизвестная кодировка")
    if encoding and encoding != "utf-8":
        try:
            return _checked(data.decode(encoding))
        except UnicodeDecodeError:
            raise NotText("файл не декодируется в выбранной кодировке") from None
    for bom, codec in _BOMS if not encoding else _BOMS[:1]:
        if data.startswith(bom):
            try:
                return _checked(data.decode(codec))
            except UnicodeDecodeError as exc:
                if codec == "utf-8-sig" and exc.reason == "unexpected end of data":
                    if warnings is not None:
                        warnings.add("truncated_utf8")
                    return _checked(exc.object[:exc.start].decode("utf-8"))
                raise NotText("файл с меткой кодировки не декодируется") from None
    if not encoding and (text := _utf16_without_bom(data)) is not None:
        return text
    if b"\x00" in data[:_SAMPLE]:
        raise NotText("это двоичный файл")
    try:
        return _checked(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data" and (encoding or not data[:exc.start].isascii()):
            if warnings is not None:
                warnings.add("truncated_utf8")
            return _checked(data[:exc.start].decode("utf-8"))   # файл обрезан посреди знака: последний знак неполный
    if encoding:
        raise NotText("файл не декодируется в выбранной кодировке")
    mixed = _utf8_with_foreign_lines(data, warnings=warnings)
    if mixed is not None:
        return _checked(mixed)
    return _checked(_single_byte(data, warnings=warnings)[1])


def _single_byte(data: bytes, preferred: str = "cp1251", *, warnings: set[str] | None = None) -> tuple[str, str]:
    """Однобайтовые кодировки декодируют любой файл: выбирает доля русских букв среди не-ASCII знаков."""
    candidates = []
    for codec in ("cp1251", "cp866"):
        try:
            text = data.decode(codec)
        except UnicodeDecodeError:
            continue
        start = next((i for i, byte in enumerate(data) if byte >= 128), 0) if data[:_SAMPLE].isascii() else 0
        sample = text[start:start + _SAMPLE]
        words = _RUSSIAN_WORD.findall(sample.lower())
        readable = sum(len(word) for word in words if len(word) > 2 and not _VOWELS.isdisjoint(word))
        candidates.append(((_russian_share(sample), readable), codec == preferred, codec, text))
    if not candidates:
        raise NotText("кодировку определить не удалось")
    score, _, codec, text = max(candidates)
    if warnings is not None and any(other == score and value != text for other, _, _, value in candidates):
        warnings.add("ambiguous_encoding")
    return codec, text


def _utf8_with_foreign_lines(data: bytes, *, warnings: set[str] | None = None) -> str | None:
    """Журнал в UTF-8, в который дописаны строки в Windows-1251 или CP866: каждая такая строка — своей кодировкой.

    Иначе одна чужая строка сделала бы однобайтовым весь файл, и русские слова остальных строк стали бы
    «кракозябрами», которых не находит ни один слой. None — строк UTF-8 с не-ASCII знаками нет.
    """
    lines = data.splitlines(keepends=True)
    decoded: list[str | None] = []
    utf8_seen = False
    for line in lines:
        try:
            decoded.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            decoded.append(None)
            continue
        utf8_seen = utf8_seen or not line.isascii()
    if not utf8_seen:
        return None
    codec, _ = _single_byte(b"".join(line for line, text in zip(lines, decoded) if text is None), warnings=warnings)
    return "".join(text if text is not None else _single_byte(line, codec)[1] for line, text in zip(lines, decoded))
