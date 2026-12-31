"""Текст из загруженного файла (раздел 9): вид по содержимому и расширению, разбор, распознавание сканов.

Сети здесь нет: распознавание страниц приходит вызываемым объектом (клиент шлюза — cleaner/local_llm.py).
"""
from __future__ import annotations

import ctypes
import io
import math
import posixpath
import re
import zipfile
import zlib
from collections.abc import Callable, Sequence
from contextlib import closing, contextmanager
from copy import copy
from dataclasses import dataclass
from email import message_from_bytes
from email.message import Message
from pathlib import PurePath
from typing import Protocol
from xml.parsers import expat

from cleaner.config import Config
from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.llm import CompletionError
from cleaner.ingest import textfiles, visible
from cleaner.native import rust

OCR_DPI = 200                       # страница A4 — около 1650×2340 точек, в пределах ocr-ru
# Изображения покрывают не меньше этой доли страницы — на них может быть основное содержимое: скан с цифровым
# заголовком, частичный слой распознавания сканера. Такая страница распознаётся и при слое текста. Логотип, подпись,
# печать и фото в тексте занимают заметно меньше; лишнее распознавание дороже по времени, но не теряет текст.
_IMAGE_SHARE = 0.3
_PDF_FORM_DEPTH = 8                 # при достижении предела страницу проверяет OCR
# Не больше стольких пт² площади изображений на один непробельный знак слоя, лежащий в них, — слой покрывает
# изображения, страница уже распознана (сканер или ПО сканирования: невидимый слой поверх растра) или это бланк
# с подложкой, и распознавать её заново не нужно (ocr-ru — 72 с на страницу). Машинописная страница A4 (500 000 пт²)
# — 1500–3500 знаков, по знаку на 140–330 пт²; изображению на всю страницу нужно не меньше 335 знаков, 5–8 строк.
# Цифровой заголовок вне изображения не засчитывается, а штамп или номер поверх скана (десятки знаков) много ниже
# порога. Редкий скан почти без текста распознаётся заново — дольше, но без потери текста.
_LAYER_AREA = 1500
# Распознавание одной страницы в ocr-ru (замер аудита 09.11.2026 — около 72 с) — только для оценки при загрузке.
OCR_PAGE_SECONDS = 72
# Непробельные знаки слоя — оценка текста снизу: Markdown Docling добавляет пробелы и разметку.
_PDF_TOO_LONG = "Документ слишком большой: его текст заведомо длиннее {} знаков. Разделите его на части"
_WORDS = re.compile(r"\w+")
_MARKDOWN_PREFIX = re.compile(r"^\s*(?:#{1,6}\s+|>\s*|[-+*]\s+)")
_MARKDOWN_INLINE = re.compile(r"(?<!\w)(\*\*|`|\*)([^\s*`][^*`]*?)(?<!\s)\1(?!\w)")
_OCR_DOWN = frozenset({"unavailable", "auth"})   # распознавание недоступно целиком, а не отказало на одной странице
_OCR_LIMIT = 20 * 1024 * 1024       # предел ocr-ru на одно изображение
_OCR_SIDE = 12_000                  # предел ocr-ru по стороне изображения, точек
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"      # контейнер OLE: MSG, старый Office и зашифрованный OOXML
_ENCRYPTED = "EncryptedPackage".encode("utf-16-le")   # поток зашифрованного OOXML в каталоге OLE
_RTF = re.compile(rb"\s*\{\\rtf")
_ZIP = b"PK\x03\x04"
_PNG = b"\x89PNG\r\n\x1a\n"
_JPEG = b"\xff\xd8\xff"
_TEXT_CONTROLS = b"\t\n\v\f\r\x1b"       # управляющие байты, которые бывают в тексте (ESC — цвета в журналах)
_OFFICE = frozenset({"docx", "xlsx", "pptx"})
_LEGACY = frozenset({"doc", "xls", "ppt"})
_MISMATCH = "Файл повреждён или его расширение не соответствует содержимому"
_LOCKED = "Файл защищён паролем: снимите защиту и загрузите его снова"
_LEGACY_REFUSED = "Старые форматы Office (.doc, .xls, .ppt) не поддерживаются: сохраните файл как .docx, .xlsx или .pptx"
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
_SHEET_MAX = (1_048_576, 16_384)    # строк и столбцов в листе Excel: край для «A:A» и «1:1»
_COORD = re.compile(r"\$?([A-Za-z]*)\$?([0-9]*)")
_SPLIT_TABLE = "Загрузите нужную часть таблицы отдельным файлом"
_HIDDEN_ONLY = ". Скрытые листы книги не извлекаются: покажите нужные листы в Excel и загрузите файл снова"
# Текст DOCX и PPTX, который Docling выводит всегда: корень основной части и пути до элемента текста от него.
_TEXT_PATHS = {
    "docx": ("document", re.compile(r"document/body(/sdt/sdtContent)*(/tbl/tr/tc)?/p(/hyperlink)?/r/t")),
    "pptx": ("sld", re.compile(r"sld/cSld/spTree(/grpSp)*/sp/txBody/p/(r|fld)/t")),
}
_SLIDE_CHROME = frozenset({"ftr", "dt", "sldNum"})     # колонтитул, дата и номер слайда Docling кладёт в FURNITURE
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


def detect_kind(filename: str, data: bytes) -> str:
    """Вид файла по сигнатуре и расширению. Имя файла используется только здесь и нигде не сохраняется."""
    ext = PurePath(filename).suffix.lower().lstrip(".")
    try:
        return rust.document_kind(ext, data)
    except ValueError as exc:
        reasons = {"empty": "Файл пустой", "legacy": _LEGACY_REFUSED, "locked": _LOCKED,
                   "mismatch": _MISMATCH, "unknown": "Формат файла не поддерживается",
                   "rtf": "Формат файла не поддерживается: RTF сохраните как .docx или .txt"}
        raise ExtractError(reasons[str(exc)]) from None


class _OtherPart(Exception):
    """Часть пакета — не та, что ищется: у книги не лист и не каталог листов (общие строки, стили, рисунки),
    у документа и презентации не основной текст и не слайд. Дальше первого элемента она не читается."""


def _parse(package: zipfile.ZipFile, part: zipfile.ZipInfo, parser, enough: Callable[[], bool]) -> None:
    """Часть пакета потоком expat: распакованный XML целиком в памяти не держится, чтение останавливается, как
    только enough(). Часть, которая не читается, пропускается: такой файл не откроет и Docling, он откажет сам."""
    try:
        with package.open(part) as stream:
            while not enough() and (chunk := stream.read(1 << 20)):
                parser.Parse(chunk, False)
    except (_OtherPart, expat.ExpatError, ValueError, OverflowError, zipfile.BadZipFile, EOFError, NotImplementedError,
            RuntimeError, zlib.error):
        pass


class _NativeOffice:
    """Keep ZIP and Expat streaming limits in the same place for both engines."""

    def __init__(self, kind: str, max_chars: int):
        self.scan = rust.OfficeScan(kind)
        self.max_chars = max_chars
        self.buffer = kind != "xlsx"

    def cells(self):
        return self.scan.area

    def text_too_long(self):
        return self.scan.shown * _CELL_CHARS > self.max_chars

    def too_long(self):
        return self.scan.chars > self.max_chars

    def full(self):
        return self.too_long() or self.text_too_long() or self.cells() > _SHEET_AREA

    def _start(self, name, attrs):
        status = self.scan.on_start(name, attrs)
        if status is None:
            raise ExtractError(_MISMATCH)
        if not status:
            raise _OtherPart

    def read(self, package, part, *, visible=True):
        self.scan.begin_part(visible)
        parser = expat.ParserCreate()
        parser.buffer_text = self.buffer
        parser.StartElementHandler, parser.EndElementHandler = self._start, self.scan.on_end
        parser.CharacterDataHandler = self.scan.on_text
        _parse(package, part, parser, self.full)


class _Text:
    """Длина текста DOCX и PPTX потоком expat (_parse) — оценка снизу длины Markdown Docling. Считаются знаки
    без пробельных и только там, откуда Docling выводит текст всегда (_TEXT_PATHS): абзацы тела, ячейки таблиц
    верхнего уровня, ссылки и элементы управления содержимым DOCX; фигуры и группы видимых слайдов PPTX.
    Не считаются колонтитулы, сноски, примечания, заметки и макеты (другие части пакета), надписи и ветви
    mc:AlternateContent (Word пишет надпись дважды), перенесённый текст и вставки в режиме исправлений, таблицы
    слайдов, скрытые слайды и фигуры, колонтитул, дата и номер слайда. Ячейки за краем сетки таблицы
    (w:tblGrid) Docling отбрасывает, а здесь они считаются: такие таблицы бывают только у файлов, собранных
    вручную."""

    def __init__(self, kind: str, max_chars: int):
        self.root, self.paths = _TEXT_PATHS[kind]
        self.max_chars = max_chars
        self.chars = 0

    def too_long(self) -> bool:
        return self.chars > self.max_chars

    def read(self, package: zipfile.ZipFile, part: zipfile.ZipInfo) -> None:
        self.path: list[str] = []
        self.skip = 0               # глубина элемента, текста под которым Docling не выводит
        self.counting = False
        parser = expat.ParserCreate()
        parser.buffer_text = True
        parser.StartElementHandler, parser.EndElementHandler = self._start, self._end
        parser.CharacterDataHandler = self._data
        _parse(package, part, parser, self.too_long)

    def _start(self, name: str, attrs: dict[str, str]) -> None:
        self.path.append(name.rpartition(":")[2])
        if self.skip:
            return
        depth, local = len(self.path), self.path[-1]
        if depth == 1:
            if local != self.root:
                raise _OtherPart
            if attrs.get("show") in ("0", "false"):         # скрытый слайд
                self.skip = 1
        elif local == "cNvPr" and attrs.get("hidden") in ("1", "true"):    # скрытая фигура слайда: p:sp/p:nvSpPr/p:cNvPr
            self.skip = depth - 2
        elif local == "ph" and attrs.get("type") in _SLIDE_CHROME:          # p:sp/p:nvSpPr/p:nvPr/p:ph
            self.skip = depth - 3
        elif local == "t":
            self.counting = self.paths.fullmatch("/".join(self.path)) is not None

    def _end(self, name: str) -> None:
        if len(self.path) == self.skip:
            self.skip = 0
        self.path.pop()
        self.counting = False

    def _data(self, data: str) -> None:
        if self.counting:
            self.chars += len("".join(data.split()))


def _hidden_worksheets(package: zipfile.ZipFile) -> set[str]:
    # Те же типы книги и нормализация связей, которые использует openpyxl.
    from openpyxl.xml.constants import ARC_WORKBOOK, XLSM, XLSX, XLTM, XLTX

    def read(part: str, tag: str) -> list[dict[str, str]]:
        rows = []
        if part in package.NameToInfo:
            parser = expat.ParserCreate(namespace_separator=" ")
            def start(name, attrs):
                if name.rpartition(" ")[2] == tag:
                    rows.append(attrs)
            parser.StartElementHandler = start
            _parse(package, package.getinfo(part), parser, lambda: False)
        return rows

    types = (XLTM, XLTX, XLSM, XLSX)
    declared = {row.get("ContentType"): row["PartName"].lstrip("/")
                for row in read("[Content_Types].xml", "Override") if "PartName" in row}
    book = next((declared[content] for content in types if content in declared), ARC_WORKBOOK)
    parent, name = posixpath.split(book)
    rels = {
        row["Id"]: (target[1:] if target.startswith("/") else posixpath.normpath(posixpath.join(parent, target)))
        for row in read(posixpath.join(parent, "_rels", name + ".rels"), "Relationship")
        if "Id" in row and (target := row.get("Target")) and row.get("TargetMode") != "External"
    }
    return rust.hidden_worksheets(read(book, "sheet"), rels)


def _number_styles(package: zipfile.ZipFile) -> set[str]:
    """Индексы стилей ячеек с процентами и обязательными ведущими нулями."""
    from openpyxl.styles.numbers import BUILTIN_FORMATS

    styles = package.NameToInfo.get("xl/styles.xml")
    if styles is None:
        return set()
    formats = {str(key): value for key, value in BUILTIN_FORMATS.items()}
    scan = rust.NumberStyles(formats)
    parser = expat.ParserCreate()
    parser.StartElementHandler, parser.EndElementHandler = scan.start, scan.end
    _parse(package, styles, parser, lambda: False)
    return scan.changed()


def _check_package(data: bytes, kind: str, max_chars: int) -> tuple[int, int, int, tuple[int, ...]]:
    """Отказ до Docling, когда разбор не уместится в память службы (MemoryMax) или его текст всё равно будет
    отклонён: ZIP-бомба, слишком много XML, таблица с заведомо длинным текстом или огромной областью листов,
    документ или презентация с заведомо длинным текстом.
    Ответ — число скрытых листов книги (у DOCX и PPTX — 0) и число рисунков пакета, текст которых не распознаётся."""
    cells = _NativeOffice(kind, max_chars)
    stats = cells.scan
    try:
        package = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ExtractError(_MISMATCH) from None
    with package:
        parts = package.infolist()
        if len(parts) > 10_000:
            raise ExtractError("Документ содержит слишком много частей")
        def chunks(part):
            bounded = copy(part)
            bounded.file_size += 1
            with package.open(bounded) as stream:
                while chunk := stream.read(1 << 20):
                    yield chunk

        try:
            images, markup, error = rust.check_package(parts, chunks, PurePath, set(_PICTURES), _UNPACKED, _MARKUP)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, zlib.error, ValueError):
            raise ExtractError(_MISMATCH) from None
        if error == "size":
            raise ExtractError(f"Документ слишком большой для разбора: без сжатия больше {_UNPACKED // 2**20} МБ")
        if error == "markup":
            raise ExtractError(f"Документ слишком большой для разбора: его разметка без сжатия больше "
                               f"{_MARKUP // 2**20} МБ. Разделите его на части")
        if error:
            raise ExtractError(_MISMATCH)
        if kind == "xlsx":             # таблица — точнее, по ячейкам: причина отказа понятнее пользователю
            hidden = _hidden_worksheets(package)
            stats.formatted_styles = _number_styles(package)
            for part in parts:
                if part.filename not in markup:
                    continue
                cells.read(package, part, visible=part.filename not in hidden)
                if cells.text_too_long():
                    raise ExtractError(
                        f"Таблица слишком большая: её текст заведомо длиннее {max_chars} знаков. {_SPLIT_TABLE}"
                    )
                if cells.cells() > _SHEET_AREA:
                    raise ExtractError(
                        f"Таблица слишком большая для разбора: в областях данных листов больше {_SHEET_AREA} клеток. "
                        f"{_SPLIT_TABLE}"
                    )
        if kind in _TEXT_PATHS:        # после предела разметки: дольше всего читается XML без текста
            text = cells
            for part in parts:
                if part.filename not in markup:
                    continue
                text.read(package, part)       # каждая часть, как у листов: основная может лежать под любым именем
                if text.too_long():
                    raise ExtractError(
                        f"Документ слишком большой: его текст заведомо длиннее {max_chars} знаков. Разделите его на части"
                    )
    return stats.hidden, images, stats.uncached, tuple(sorted(stats.formatted_columns))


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


_Box = tuple[float, float, float, float]       # лево, низ, право, верх в координатах страницы


def _bounds(page):
    x1, y1, x2, y2 = page.get_bbox()
    return min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2)


def _images(page) -> tuple[bool, list[_Box], bool]:
    """Есть ли на странице изображения и их прямоугольники, обрезанные по CropBox. Границы объекта внутри
    Form XObject pdfium даёт в координатах формы — они переводятся в координаты страницы матрицами форм-родителей."""
    import pypdfium2 as pdfium
    import pypdfium2.raw as pdfium_c

    left, bottom, right, top = _bounds(page)
    found, boxes, truncated = False, [], False
    kinds = [pdfium_c.FPDF_PAGEOBJ_IMAGE, pdfium_c.FPDF_PAGEOBJ_FORM]
    for image in page.get_objects(filter=kinds, max_depth=_PDF_FORM_DEPTH):
        if image.type == pdfium_c.FPDF_PAGEOBJ_FORM:
            if image.level == _PDF_FORM_DEPTH - 1:
                truncated = True
            continue
        found = True
        try:
            box = image.get_bounds()
        except pdfium.PdfiumError:
            continue
        form = image.container
        while form is not None:
            box = form.get_matrix().on_rect(*box)
            form = form.container
        box = (max(box[0], left), max(box[1], bottom), min(box[2], right), min(box[3], top))
        if box[2] > box[0] and box[3] > box[1]:
            boxes.append(box)
    return found, boxes, truncated


def _layer_inside(textpage, boxes: list[_Box]) -> int:
    """Непробельные знаки слоя текста, середина которых лежит внутри какого-нибудь из изображений."""
    import pypdfium2.raw as pdfium_c

    inside = 0
    left, bottom, right, top = (ctypes.c_double() for _ in range(4))
    for index in range(textpage.count_chars()):
        code = pdfium_c.FPDFText_GetUnicode(textpage, index)
        if not 0 < code <= 0x10FFFF or chr(code).isspace():
            continue
        if not pdfium_c.FPDFText_GetCharBox(textpage, index, left, right, bottom, top):    # порядок в pdfium — лпнв
            continue
        x, y = (left.value + right.value) / 2, (bottom.value + top.value) / 2
        inside += any(box[0] <= x <= box[2] and box[1] <= y <= box[3] for box in boxes)
    return inside


def _page_kinds(data: bytes, pdf=None) -> list[tuple[str, bool, int]]:
    """Вид страницы, есть ли на ней изображения и непробельных знаков в её слое текста. scan — в слое текста нет
    знаков, а изображение есть: только распознавание; mixed — слой текста есть, но изображения покрывают заметную долю
    страницы, а слой их не покрывает (_LAYER_AREA): и слой, и распознавание; text — только слой текста."""
    if pdf is None:
        with _open_pdf(data) as document:
            return _page_kinds(data, document)
    from docling.utils.locks import pypdfium2_lock

    with pypdfium2_lock:
        result = []
        for index in range(len(pdf)):
            with closing(pdf[index]) as page, closing(page.get_textpage()) as textpage:
                width, height = page.get_size()
                if not (0 < width <= _OCR_SIDE / 2 and 0 < height <= _OCR_SIDE / 2 and width * height <= 25_000_000):
                    raise ExtractError("Превышен размер страницы PDF")
                text = textpage.get_text_range()
                found, boxes, truncated = _images(page)
                left, bottom, right, top = _bounds(page)
                chars, covered = rust.pdf_classify(text, (left, bottom, right, top), boxes, found, truncated, _IMAGE_SHARE)
                if covered < 0:
                    kind = "mixed" if chars else "scan"
                else:
                    kind = "text" if not covered or _layer_inside(textpage, boxes) * _LAYER_AREA >= covered else "mixed"
                result.append((kind, found or truncated, chars))
                continue
        return result


@dataclass(frozen=True)
class PdfEstimate:
    """Оценка PDF до разбора (_page_kinds — доли секунды, без Docling и распознавания)."""
    pages: int
    ocr_pages: int              # страницы, которые пойдут на распознавание: сканы, смешанные, при ocr_all — все
    layer_chars: int            # непробельные знаки слоя страниц, которые разберёт Docling: оценка текста снизу

    @property
    def minutes(self) -> int:
        return math.ceil(self.ocr_pages * OCR_PAGE_SECONDS / 60)

    def summary(self) -> str:
        if not self.ocr_pages:
            return f"страниц {self.pages}"
        return f"страниц {self.pages}, из них сканов {self.ocr_pages}, ≈{self.minutes} мин распознавания"

    def check(self, max_chars: int) -> None:
        """Отказ до Docling: текст заведомо длиннее предела, и элемент всё равно отклонили бы — после минут разбора."""
        if self.layer_chars > max_chars:
            raise ExtractError(_PDF_TOO_LONG.format(max_chars))


def _estimate(found: list[tuple[str, bool, int]], ocr_all: bool) -> PdfEstimate:
    _, ocr, chars = rust.pdf_plan(found, ocr_all)
    return PdfEstimate(len(found), len(ocr), chars)


def estimate_pdf(data: bytes, ocr_all: bool = False) -> PdfEstimate:
    """Оценка при загрузке (страниц, на распознавание, минут) — до постановки в очередь. ExtractError — PDF не открыть."""
    return _estimate(_page_kinds(data), ocr_all)


def _key(text: str) -> str:
    return " ".join(_MARKDOWN_INLINE.sub(r"\2", _MARKDOWN_PREFIX.sub("", text)).casefold().split())


def _numeric_conflicts(recognised: str, layer: str) -> bool:
    def values(line):
        key = _key(line)
        words = "".join(ch for ch in key if ch.isalpha())
        numbers = tuple(re.findall(r"\d+(?:[,.]\d+)*", key))
        return words, numbers

    lines = [line for line in recognised.splitlines() if line.strip()]
    return rust.pdf_conflicts(
        [_key(" ".join(lines[i:j])) for i in range(len(lines)) for j in range(i + 1, min(i + 3, len(lines)) + 1)],
        [_key(line) for line in layer.splitlines()],
    )


def _merge(recognised: str, layer: str) -> str:
    """Сопоставить строки по вхождениям. Цифровой слой уточняет разделители чисел при однозначном совпадении."""
    if not layer.strip():
        return recognised.strip()
    ocr_lines = recognised.splitlines()
    ocr_keys = [_key(line) for line in ocr_lines]
    layer_lines = [(line, _key(line)) for line in layer.splitlines()]
    return rust.pdf_merge(list(zip(ocr_lines, ocr_keys)), layer_lines)


def _scale(width: float, height: float) -> float:
    """200 точек на дюйм, но не больше 12 000 точек по стороне — предел ocr-ru. Иначе страница огромного
    размера стала бы картинкой в гигабайты и упёрлась бы в предел памяти службы."""
    return min(OCR_DPI / 72, _OCR_SIDE / max(width, height, 1), math.sqrt(36_000_000 / max(width * height, 1)))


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


def _empty_email_body(message: Message) -> None:
    for key in ("Content-Type", "Content-Disposition", "Content-Transfer-Encoding", "Content-ID"):
        del message[key]
    message.set_payload("")


def _eml_without_attachments(data: bytes, html_to_text=None) -> tuple[bytes, int]:
    """Считаем и убираем вложения до Docling: mailparser иначе читает и тело вложенного письма."""
    message = message_from_bytes(data)
    selected = rust.visible_mail(message, _empty_email_body, html_to_text is not None)
    if selected is None:
        raise ExtractError(_MISMATCH)
    count, body, html = selected
    # Docling выбирает text/plain даже у mixed. Переводим независимые HTML-части в Markdown в порядке вложения.
    if html and (len(body) > 1):
        for part in html:
            payload = part.get_payload(decode=True) or b""
            try:
                content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            except LookupError:
                content = payload.decode("utf-8", errors="replace")
            markdown = html_to_text(content.encode("utf-8"), "html")
            _empty_email_body(part)
            part.set_type("text/plain")
            part.set_payload(markdown, charset="utf-8")
        message.set_payload(body)
        message.set_type("multipart/mixed")
        return message.as_bytes(), count
    return (message.as_bytes() if count else data), count


def _msg_attachment_count(data: bytes) -> int:
    from olefile import OleFileIO

    # Тот же корневой каталог хранилищ вложений, что у oxmsg, без второго чтения всех потоков документа.
    with io.BytesIO(data) as stream, OleFileIO(stream) as container:
        return sum(
            len(path) == 1 and path[0].startswith("__attach_version1.0_#")
            for path in container.listdir(streams=False, storages=True)
        )


class Extractor:
    def __init__(self, documents: Documents, ocr: Ocr, max_chars: int = 500_000, max_file_mb: int = Config.max_file_mb):
        self.documents = documents
        self.ocr = ocr
        self.max_chars = max_chars          # предел текста элемента (max_text_chars): длиннее служба не очистит
        self.max_file_mb = max_file_mb

    def extract(
        self, filename: str, data: bytes, progress: Progress = lambda done, total: None, ocr_all: bool = False,
        *, encoding: str = "", csv_raw: bool = False,
    ) -> Extracted:
        """ocr_all — распознать каждую страницу PDF, и со слоем текста тоже (выбор пользователя при загрузке)."""
        if len(data) > self.max_file_mb * 2**20:
            raise ExtractError(f"Файл больше {self.max_file_mb} МБ")
        kind = detect_kind(filename, data)
        if encoding and kind != "text":
            raise ExtractError("Кодировку можно выбрать только для текстового файла")
        if kind == "pdf":
            result = self._pdf(data, progress, ocr_all)
        elif kind == "image":
            result = self._image(data, progress)
        elif kind == "text":
            try:
                warnings = set()
                text = textfiles.decode(data, warnings=warnings, encoding=encoding)
                if not csv_raw and PurePath(filename).suffix.lower() == ".csv":
                    text = visible.csv_table(text)
                result = Extracted(text, "text", truncated_utf8="truncated_utf8" in warnings,
                                   ambiguous_encoding="ambiguous_encoding" in warnings)
            except textfiles.NotText as exc:
                raise ExtractError(f"Формат файла не поддерживается: {exc}") from None
        else:
            hidden, images, formulas, columns = _check_package(data, kind, self.max_chars) if kind in _OFFICE else (0, 0, 0, ())
            attachments = 0
            omissions = {}
            if kind in _OFFICE:
                text, omissions = visible.office(data, kind, self.documents.convert, self.max_chars)
            elif kind == "eml":
                from email.policy import default
                message = message_from_bytes(data, policy=default)
                headers = [f"{name}: {value}" for name in ("Cc", "Reply-To") for value in message.get_all(name, [])]
                if "Bcc" in message:
                    omissions["bcc"] = 1
                    del message["Bcc"]
                    data = message.as_bytes()
                data, attachments = _eml_without_attachments(data, self.documents.convert)
                text = "\n".join([*headers, self.documents.convert(data, kind)])
            else:
                text = self.documents.convert(data, kind)
            if kind == "msg":
                attachments = _msg_attachment_count(data)
            result = Extracted(text, kind, hidden_sheets=hidden, images=images, omitted_attachments=attachments,
                               uncached_formulas=formulas, formatted_columns=columns, omissions=omissions or None)
        if not result.text.strip():
            if result.uncached_formulas:
                raise ExtractError("В книге нет извлекаемых значений. Пересчитайте формулы, сохраните книгу в Excel и загрузите снова.")
            raise ExtractError("В файле не найден текст" + (_HIDDEN_ONLY if result.hidden_sheets else ""))
        return result

    def _page(self, image: bytes, mime: str, number: int) -> tuple[str, tuple[int, ...]]:
        """_PageRefused — отказ этой страницы; недоступное целиком распознавание (_OCR_DOWN) — ExtractError."""
        if len(image) > _OCR_LIMIT:
            raise _PageRefused("Изображение больше 20 МБ: распознавание его не примет")
        try:
            text = self.ocr(image, mime)
            return (text, ()) if text.strip() else ("", (number,))
        except DetectorError as exc:
            raise ExtractError(f"Распознавание текста не выполнено: {exc}") from None
        except CompletionError as exc:
            if exc.code == "ocr_empty":
                return "", (number,)
            error = ExtractError if exc.code in _OCR_DOWN else _PageRefused
            raise error(f"Распознавание текста не выполнено: {exc}") from None

    def _image(self, data: bytes, progress: Progress) -> Extracted:
        progress(0, 1)
        text, unread = self._page(data, "image/png" if data.startswith(_PNG) else "image/jpeg", 1)
        progress(1, 1)
        return Extracted(text, "image", 1, () if unread else (1,), unread)

    def _over_layer(self, pdf, number: int) -> tuple[str | None, bool]:
        """Распознавание страницы, у которой есть и слой текста. Отказ не прерывает разбор: слой остаётся, страница —
        сомнительной полноты. Ответ — текст (None — не распознано) и признак, что распознавание недоступно целиком."""
        image = _render(pdf, number)
        if len(image) > _OCR_LIMIT:
            return None, False
        try:
            return self.ocr(image, "image/png"), False
        except CompletionError as exc:
            return ("", False) if exc.code == "ocr_empty" else (None, exc.code in _OCR_DOWN)
        except DetectorError:           # ключ шлюза не задан или адрес отклонён (engines.client)
            return None, True

    def _pdf(self, data: bytes, progress: Progress, ocr_all: bool = False) -> Extracted:
        with _open_pdf(data) as pdf:
            return self._pdf_open(pdf, data, progress, ocr_all)

    def _pdf_open(self, pdf, data: bytes, progress: Progress, ocr_all: bool) -> Extracted:
        found = _page_kinds(data, pdf)
        def scan(number):
            try:
                text, _ = self._page(_render(pdf, number), "image/png", number)
                return text, None
            except _PageRefused as exc:
                return "", str(exc)

        return rust.extract_pdf(
            found, ocr_all, self.max_chars,
            lambda pages, ocr: self.documents.pdf_pages(data, pages, ocr_pages=ocr),
            scan, lambda number: self._over_layer(pdf, number),
            lambda text, layer: (_merge(text, layer), _numeric_conflicts(text, layer)),
            progress, Extracted, ExtractError, _PDF_TOO_LONG.format(self.max_chars),
        )
