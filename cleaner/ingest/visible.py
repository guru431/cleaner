"""Visible Office content, after the extractor's package and size checks."""
import csv
import io
import zipfile
from contextlib import closing

from cleaner.native import rust


def table(rows):
    return rust.markdown_table([[str(value) for value in row] for row in rows])


def csv_table(text):
    return rust.csv_table(text, csv.field_size_limit()) or text


def _workbook(data, omissions, max_chars):
    from openpyxl import load_workbook
    from openpyxl.worksheet._reader import WorkSheetParser
    from cleaner.ingest.extract import ExtractError

    class Reader(WorkSheetParser):
        def parse_column_dimensions(self, col):
            if "min" not in col.attrib:
                if "max" not in col.attrib:
                    return
                col.set("min", col.get("max"))
            super().parse_column_dimensions(col)

    # Read-only mode never materializes drawings, charts or image relationships.
    with closing(load_workbook(io.BytesIO(data), read_only=True, data_only=True, keep_links=False)) as book:
        def read(sheet, remaining):
            with sheet._get_source() as source:
                parser = Reader(source, sheet._shared_strings, data_only=True, epoch=book.epoch,
                                date_formats=book._date_formats, timedelta_formats=book._timedelta_formats)
                return rust.visible_sheet(parser, sheet.title, remaining)

        result = rust.visible_workbook(book.worksheets, read, max_chars, omissions)
        if result is None:
            raise ExtractError("Таблица слишком большая. Разделите её на части")
        return result


def _word(data, omissions):
    from docx import Document
    from docx.oxml.ns import qn
    from docx.text.run import Run

    from docx.opc.constants import CONTENT_TYPE as CT
    from docx.opc.oxml import serialize_part_xml
    from docx.oxml.parser import parse_xml

    try:
        doc = Document(io.BytesIO(data))
    except (ValueError, KeyError):
        from docling.backend.msword_backend import MsWordDocumentBackend
        doc = MsWordDocumentBackend.load_msword_file(io.BytesIO(data), "memory")
    removed = rust.visible_word(doc, Run, qn, (CT.WML_FOOTNOTES, CT.WML_ENDNOTES), parse_xml, serialize_part_xml)
    if removed:
        omissions["runs"] = removed
    return doc


def _slides(data, omissions):
    from pptx import Presentation
    from pptx.oxml.ns import qn

    deck = Presentation(io.BytesIO(data))
    tags = {qn(f"p:{tag}") for tag in ("sp", "grpSp", "graphicFrame", "cxnSp", "pic")}
    slides, shapes = rust.visible_slides(deck, tags, qn("p:grpSp"), "*/" + qn("p:cNvPr"), qn("r:id"))
    if slides:
        omissions["slides"] = slides
    if shapes:
        omissions["shapes"] = shapes
    return deck


def office(data, kind, convert, max_chars=500_000):
    from cleaner.ingest.extract import ExtractError

    omissions = {}
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        if "[Content_Types].xml" not in package.NameToInfo:
            return convert(data, kind), omissions
    try:
        if kind == "xlsx":
            return _workbook(data, omissions, max_chars), omissions
        document = _word(data, omissions) if kind == "docx" else _slides(data, omissions)
        if omissions:
            result = io.BytesIO()
            document.save(result)
            data = result.getvalue()
    except ExtractError:
        raise
    except Exception:
        raise ExtractError("Файл повреждён или его не удалось разобрать") from None
    return convert(data, kind), omissions
