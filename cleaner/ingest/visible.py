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

    def check(size):
        if size > max_chars:
            raise ExtractError("Таблица слишком большая. Разделите её на части")

    sections = []
    # Read-only mode never materializes drawings, charts or image relationships.
    with closing(load_workbook(io.BytesIO(data), read_only=True, data_only=True, keep_links=False)) as book:
        for sheet in book.worksheets:
            if sheet.sheet_state != "visible":
                continue
            values, rows, cols = {}, set(), set()
            length = 0
            with sheet._get_source() as source:
                parser = Reader(source, sheet._shared_strings, data_only=True, epoch=book.epoch,
                                date_formats=book._date_formats, timedelta_formats=book._timedelta_formats)
                result = rust.visible_sheet(parser, sheet.title, max_chars)
                if result is None:
                    raise ExtractError("Таблица слишком большая. Разделите её на части")
                section, skipped_rows, skipped_columns = result
                for key, count in (("rows", skipped_rows), ("columns", skipped_columns)):
                    if count:
                        omissions[key] = omissions.get(key, 0) + count
                if section:
                    max_chars -= len(section) + (2 if sections else 0)
                    check(0)
                    sections.append(section)
                continue
            for key, count in (("rows", len(rows)), ("columns", len(cols))):
                if count:
                    omissions[key] = omissions.get(key, 0) + count
            if values:
                columns = sorted({c for r, c in values})
                indices = sorted({r for r, c in values})
                check(length + 3 * len(columns) * len(indices))
                visible = [[values.get((r, c), "") for c in columns] for r in indices]
                section = "## " + sheet.title + "\n\n" + table(visible)
                max_chars -= len(section) + (2 if sections else 0)
                check(0)
                sections.append(section)
    return "\n\n".join(sections)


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
    default = doc.styles.default(1)
    default_id = default.style_id if default is not None else None
    mark = doc.styles.element.find("/".join(qn("w:" + tag) for tag in ("docDefaults", "rPrDefault", "rPr", "vanish")))
    default_hidden = mark is not None and mark.get(qn("w:val"), "1") not in ("0", "false", "off")
    styles = {s.style_id: s for s in doc.styles if hasattr(s, "font")}

    def hidden(style_id):
        seen = set()
        style = styles.get(style_id)
        while hasattr(style, "font") and style.style_id not in seen:
            seen.add(style.style_id)
            if style.font.hidden is not None:
                return style.font.hidden
            style = style.base_style
        return None

    for part in doc.part.package.parts:
        root = getattr(part, "element", None)
        note = part.content_type in (CT.WML_FOOTNOTES, CT.WML_ENDNOTES)
        if note:
            root = parse_xml(part.blob)
        if root is None:
            continue
        removed = rust.visible_runs(root, styles, Run, qn("w:r"), qn("w:p"), default_id, default_hidden)
        if removed:
            omissions["runs"] = omissions.get("runs", 0) + removed
            if note:
                part._blob = serialize_part_xml(root)
        continue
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
