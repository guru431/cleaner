"""Document boundaries shared with PDFium, Docling, Expat and MIME."""
from email.message import EmailMessage
from email.parser import BytesParser
from types import SimpleNamespace

import pytest

from cleaner.ingest.extract import ExtractError, Extractor
from cleaner.native import rust


def test_office_xml_stream_closes_on_skip_limit_and_invalid_coordinates():
    class Stream:
        def __init__(self, value):
            self.value = value
            self.reads = 0
            self.closed = False

        def read(self, size):
            assert size == 1 << 20 and self.reads == 0
            self.reads += 1
            return self.value

        def close(self):
            self.closed = True

    package = SimpleNamespace(open=lambda part: part)
    reader = rust.OfficeReader("xlsx", (2, 3, 100))
    for data in (b"<styles>", b"<worksheet><sheetData><row><c><v>1</v></c>"):
        part = Stream(data)
        reader.read(package, part)
        assert part.closed and part.reads == 1
    reader = rust.OfficeReader("xlsx", (100, 3, 100))
    invalid = Stream(b"<worksheet><sheetData><row><c r='?'>")
    with pytest.raises(ExtractError, match="повреждён"):
        reader.read(package, invalid)
    assert invalid.closed


def test_office_intake_reuses_preflight_directory_and_closes_before_conversion(monkeypatch):
    import io
    import zipfile

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("word/document.xml", b"<w:document/>")
        archive.writestr("word/media/example.PNG", b"sample")
    opened = []
    original = zipfile.ZipFile

    def tracking(stream):
        opened.append(original(stream))
        return opened[-1]

    def convert(source, kind):
        assert source == data.getvalue() and kind == "docx"
        assert len(opened) == 1 and opened[0].fp is None
        return "sample"

    monkeypatch.setattr(zipfile, "ZipFile", tracking)
    extracted = Extractor(SimpleNamespace(convert=convert), None).extract("file.DOCX", data.getvalue())
    assert (extracted.text, extracted.images) == ("sample", 1)


def test_pdf_export_splits_only_spans_touching_recognition():
    class Text:
        text = "Первый 🌿 второй"
        prov = [SimpleNamespace(page_no=1, charspan=(0, 8)), SimpleNamespace(page_no=2, charspan=(9, 15))]

    item = Text()
    values = rust.pdf_export([1], [2], [(item, 0)], Text, lambda page: (page, item.text, item.prov[0].page_no))
    assert values == {1: (1, "Первый 🌿", 1), 2: (2, "второй", 2)}
    other = Text()
    assert rust.pdf_export([1], [3], [(other, 0)], Text, lambda _: other.text) == {1: Text.text}


def test_mixed_page_respects_marks_unicode_and_numeric_conflicts():
    ocr = "## **СЧЁТ** 10,20\n*Straße*"
    same, conflict = rust.pdf_reconcile(ocr, "> счёт 10,20\nSTRASSE")
    assert same == ocr and not conflict
    _, conflict = rust.pdf_reconcile("По договору\n\nоплачено\n15,50", "По договору оплачено 15,51")
    assert conflict


def test_mixed_mail_discards_bcc_and_attachments_before_conversion():
    message = EmailMessage()
    message["Cc"] = "friend@example.org"
    message["Bcc"] = "hidden@example.org"
    message.set_content("first")
    message.make_mixed()
    html = EmailMessage()
    html.set_content("<p>second</p>", subtype="html")
    message.attach(html)
    message.add_attachment(b"do not include", maintype="application", subtype="octet-stream")
    calls = []

    def convert(data, kind):
        calls.append(kind)
        if kind == "html":
            assert b"second" in data
            return "second"
        parts = BytesParser().parsebytes(data)
        assert not parts.get_all("Bcc")
        return " ".join(p.get_payload(decode=True).decode().strip() for p in parts.get_payload())

    result = Extractor(SimpleNamespace(convert=convert), None).extract("input.eml", message.as_bytes())
    assert result.omitted_attachments == 1 and result.omissions == {"bcc": 1}
    assert result.text == "Cc: friend@example.org\nfirst second"
    assert calls == ["html", "eml"]


def test_spreadsheet_size_counts_separator_and_omissions_across_sheets():
    sheets = [SimpleNamespace(sheet_state=kind) for kind in ["visible", "hidden", "visible"]]
    remaining = []

    def read(sheet, limit):
        assert sheet.sheet_state == "visible"
        remaining.append(limit)
        return "ёж", 1, 2

    omissions = {}
    assert rust.visible_workbook(sheets, read, 6, omissions) == "ёж\n\nёж"
    assert omissions == {"rows": 2, "columns": 4} and remaining == [6, 4]
    assert rust.visible_workbook(sheets, read, 5, {}) is None


def test_hidden_worksheets_resolve_relocated_relationships_and_ignore_external():
    rows = {
        ("[Content_Types].xml", "Override"): [{"ContentType": "sheet", "PartName": "/nested/xl/book.xml"}],
        ("nested/xl/_rels/book.xml.rels", "Relationship"): [
            {"Id": "1", "Target": "../sheet.xml"}, {"Id": "2", "Target": "/nested/./other.xml"},
            {"Id": "3", "Target": "foreign.xml", "TargetMode": "External"},
        ],
        ("nested/xl/book.xml", "sheet"): [
            {"r id": "1", "state": "hidden"}, {"r id": "2"}, {"r id": "3", "state": "hidden"},
        ],
    }

    def read(path, tag):
        if (path, tag) not in rows:
            pytest.fail("unexpected relationship")
        return rows[path, tag]

    assert rust.office_hidden(read, ["sheet"], "xl/workbook.xml") == {"nested/sheet.xml"}
