"""Текст из загруженного файла (раздел 9): вид по содержимому и расширению, разбор, распознавание сканов.

Сети здесь нет: распознавание страниц приходит вызываемым объектом (клиент шлюза — cleaner/local_llm.py).
"""
from __future__ import annotations

import io
from collections.abc import Callable, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from email import message_from_bytes
from pathlib import PurePath
from typing import Protocol

from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.llm import CompletionError
from cleaner.native import rust

OCR_DPI = 200                       # страница A4 — около 1650×2340 точек, в пределах ocr-ru
PdfEstimate = rust.PdfEstimate
# Непробельные знаки слоя — оценка текста снизу: Markdown Docling добавляет пробелы и разметку.
_PDF_TOO_LONG = "Документ слишком большой: его текст заведомо длиннее {} знаков. Разделите его на части"
_MISMATCH = rust.DOCUMENT_MISMATCH
_LOCKED = rust.DOCUMENT_LOCKED
# Пределы до Docling (замеры 15.10.2026 на машине разработки): openpyxl грузит книгу целиком, а Docling создаёт
# объект на каждую клетку области данных, пустую тоже. Плотная таблица — около 2,8 КБ памяти на ячейку
# (100 000 строк × 6 столбцов: +1,7 ГБ и 9,1 млн знаков текста), клетка объединения — 1,3 КБ, пустая
# оформленная ячейка — 380 байт, пустая клетка области — 210 байт. DOCX — 19–41 МБ памяти на 1 МБ XML
# (20 МБ XML, 1,2 МБ в ZIP: +0,8 ГБ, 12 млн знаков, 3 минуты), PPTX — 26; 32 МБ XML — меньше 500 000 знаков текста
# только при разметке больше 64 байт на знак, а оформление каждого слова отдельно даёт 30. Оценка текста DOCX
# и PPTX (_Text) отказывает такому документу за сотые доли секунды; 31 МБ XML с оформлением каждого знака
# (текст в пределе) она читает целиком за 1,8 с.
_UNPACKED = 256 * 1024 * 1024       # все части документа Office без сжатия
_MARKUP = 32 * 1024 * 1024          # части XML без сжатия: их разбор и даёт рост памяти
_CELL_CHARS = 3                     # ячейка со значением — не меньше стольких знаков Markdown (замер: от 5,25)
_SHEET_AREA = 1_000_000             # клеток в областях листов вместе с пустыми: до 0,4 ГБ
# Рисунки в каталогах media пакета Office: Docling их не распознаёт (do_ocr=False, заглушки картинок не выводятся).
_PICTURES = frozenset({"png", "jpg", "jpeg", "jfif", "gif", "bmp", "tif", "tiff", "webp", "emf", "wmf"})


class ExtractError(Exception):
    """Текст не извлечён. Сообщение показывается пользователю: в нём нет содержимого файла (FR-2.9)."""


class _PageRefused(ExtractError):
    """Распознавание отказало на этой странице, а не недоступно целиком: у изображения — отказ файла, у страницы скана
    PDF — страница без текста (Extracted.failed_pages)."""


@dataclass(frozen=True)
class Extracted:
    text: str
    kind: str                              # pdf | docx | xlsx | pptx | html | eml | msg | image | text
    pages: int = 0
    ocr_pages: tuple[int, ...] = ()        # страницы, текст которых получен распознаванием (FR-2.5)
    unread_pages: tuple[int, ...] = ()     # на них распознавание не нашло ни одного знака
    failed_pages: tuple[int, ...] = ()     # страницы скана PDF, распознавание которых отказало: их текста нет
    hidden_sheets: int = 0                 # скрытые листы книги: Docling кладёт их в невидимый слой, их текста нет
    doubtful_pages: tuple[int, ...] = ()   # распознавание не дало текста: взят только текстовый слой
    images: int = 0                        # встроенные изображения DOCX, XLSX и PPTX: их текст не распознаётся
    truncated_utf8: bool = False
    ambiguous_encoding: bool = False
    uncached_formulas: int = 0
    formatted_columns: tuple[int, ...] = ()
    numeric_conflicts: tuple[int, ...] = ()
    omitted_attachments: int = 0          # вложения письма: имена и содержимое не хранятся
    page_bounds: tuple[tuple[int, int, int], ...] = ()
    omissions: dict | None = None


class Documents(Protocol):
    """Разбор офисных документов, писем, HTML и PDF с текстом (cleaner/ingest/documents.py — Docling)."""

    def convert(self, data: bytes, kind: str) -> str: ...

    def pdf_pages(self, data: bytes, pages: Sequence[int], *, ocr_pages: Sequence[int] = ()) -> dict[int, str]: ...


Ocr = Callable[[bytes, str], str]          # изображение, MIME -> Markdown страницы
Progress = Callable[[int, int], None]      # сделано, всего


detect_kind = rust.detect_kind


class _OtherPart(Exception):
    """Часть пакета — не та, что ищется: у книги не лист и не каталог листов (общие строки, стили, рисунки),
    у документа и презентации не основной текст и не слайд. Дальше первого элемента она не читается."""


def _Text(kind: str, max_chars: int):
    """Потоковая оценка размера Office. Expat передаёт события в Rust до первого превышения лимита."""
    return rust.OfficeReader(kind, (max_chars, _CELL_CHARS, _SHEET_AREA))


_check_package = rust.office_stats


@contextmanager
def _open_pdf(data: bytes):
    from docling.utils.locks import pypdfium2_lock

    import pypdfium2 as pdfium
    import pypdfium2.raw as pdfium_c

    # Блокировка та же, которую берёт PDFium-бэкенд Docling в своих рабочих потоках.
    with pypdfium2_lock:
        try:
            pdf = pdfium.PdfDocument(data)
        except pdfium.PdfiumError as exc:
            if exc.err_code == pdfium_c.FPDF_ERR_PASSWORD:
                raise ExtractError(_LOCKED) from None
            raise ExtractError("PDF повреждён или не разбирается") from None
    try:
        yield pdf
    finally:
        with pypdfium2_lock:
            pdf.close()


_page_kinds = rust.page_kinds
estimate_pdf = rust.estimate_pdf


def _merge(recognised: str, layer: str) -> str:
    """Сопоставить строки по вхождениям. Цифровой слой уточняет разделители чисел при однозначном совпадении."""
    return rust.pdf_reconcile(recognised, layer)[0]


def _scale(width: float, height: float) -> float:
    """200 точек на дюйм, но не больше 12 000 точек по стороне — предел ocr-ru. Иначе страница огромного
    размера стала бы картинкой в гигабайты и упёрлась бы в предел памяти службы."""
    return rust.pdf_scale(width, height, OCR_DPI)


def _render(pdf, number: int) -> bytes:
    """Страница скана — PNG для ocr-ru."""
    from docling.utils.locks import pypdfium2_lock

    with (pypdfium2_lock, closing(pdf[number - 1]) as page,
          closing(page.render(scale=_scale(*page.get_size()))) as bitmap, bitmap.to_pil() as source):
        image = source.copy()
    with image:
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
        return buffer.getvalue()


def _msg_attachment_count(data: bytes) -> int:
    from olefile import OleFileIO

    # Тот же корневой каталог хранилищ вложений, что у oxmsg, без второго чтения всех потоков документа.
    with io.BytesIO(data) as stream, OleFileIO(stream) as container:
        return rust.msg_attachment_count(container.listdir(streams=False, storages=True))


Extractor = rust.Extractor
