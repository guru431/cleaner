"""Visible Office content, after the extractor's package and size checks."""
import csv
import io
import zipfile


def table(rows):
    def line(values):
        cells = (str(value).replace("|", r"\|").replace("\r\n", "\n").replace("\n", "<br>") for value in values)
        return "| " + " | ".join(cells) + " |"

    return "\n".join([line(rows[0]), line(["---"] * len(rows[0])), *(line(row) for row in rows[1:])])


def csv_table(text):
    for delimiter in (";", ",", "\t"):
        try:
            rows = [row for row in csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True) if row]
        except csv.Error:
            continue
        if len(rows) >= 2 and len(rows[0]) > 1 and all(len(row) == len(rows[0]) for row in rows):
            return table(rows)
    return text


def _workbook(data, omissions):
    from openpyxl import load_workbook

    book = load_workbook(io.BytesIO(data), data_only=True, keep_links=False)
    sections = []
    for sheet in book.worksheets:
        if sheet.sheet_state != "visible":
            continue
        rows = {r for r, dim in sheet.row_dimensions.items() if dim.hidden or dim.height == 0}
        cols = {col for dim in sheet.column_dimensions.values() if dim.hidden or dim.width == 0
                for col in range(max(1, dim.min), min(16384, dim.max) + 1)}
        for key, count in (("rows", len(rows)), ("columns", len(cols))):
            if count:
                omissions[key] = omissions.get(key, 0) + count
        # Sparse coordinates can start far from A1. Keep headers aligned with their values.
        values = {(r, c): cell.value for (r, c), cell in sheet._cells.items()
                  if r not in rows and c not in cols and cell.value is not None}
        if not values:
            continue
        columns = sorted({c for r, c in values})
        visible = [[values.get((r, c), "") for c in columns] for r in sorted({r for r, c in values})]
        sections.append("## " + sheet.title + "\n\n" + table(visible))
    return "\n\n".join(sections)


def _word(data, omissions):
    from docx import Document
    from docx.oxml.ns import qn
    from docx.text.run import Run

    doc = Document(io.BytesIO(data))
    styles = {s.style_id: s for s in doc.styles if hasattr(s, "font")}

    def hidden(style_id):
        seen = set()
        style = styles.get(style_id)
        while style is not None and style.style_id not in seen:
            seen.add(style.style_id)
            if style.font.hidden is not None:
                return style.font.hidden
            style = style.base_style
        return None

    for part in doc.part.package.parts:
        root = getattr(part, "element", None)
        if root is None:
            continue
        for node in list(root.iter(qn("w:r"))):
            run = Run(node, None)
            vanish = run.font.hidden
            if vanish is None:
                vanish = hidden(node.style)
            if vanish is None:
                paragraph = next(node.iterancestors(qn("w:p")), None)
                if paragraph is not None:
                    vanish = hidden(paragraph.style or doc.styles.default(1).style_id)
            if vanish or run.font.spec_vanish:
                node.getparent().remove(node)
                omissions["runs"] = omissions.get("runs", 0) + 1
    return doc


def _slides(data, omissions):
    from pptx import Presentation
    from pptx.oxml.ns import qn

    deck = Presentation(io.BytesIO(data))
    ids = deck.slides._sldIdLst
    for number, (entry, slide) in enumerate(zip(list(ids), list(deck.slides)), 1):
        if slide._element.get("show", "1").lower() in ("0", "false", "off"):
            omissions.setdefault("slides", []).append(number)
            deck.part.drop_rel(entry.get(qn("r:id")))
            ids.remove(entry)
    return deck


def office(data, kind, convert):
    from cleaner.ingest.extract import ExtractError

    omissions = {}
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        if "[Content_Types].xml" not in package.NameToInfo:
            return convert(data, kind), omissions
    try:
        if kind == "xlsx":
            return _workbook(data, omissions), omissions
        document = _word(data, omissions) if kind == "docx" else _slides(data, omissions)
        if omissions:
            result = io.BytesIO()
            document.save(result)
            data = result.getvalue()
    except Exception:
        raise ExtractError("Файл повреждён или его не удалось разобрать") from None
    return convert(data, kind), omissions
