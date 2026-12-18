"""Docling на сгенерированных документах, без сети (NFR-2, AC-2.2 — часть, которую можно проверить без сервера)."""
import io
import os
import sys
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest
from pdfgen import make_pdf

from cleaner.ingest.documents import Docling
from cleaner.ingest.extract import ExtractError, Extractor, _Text
from cleaner.models import DOCLING_DIR

# Находка «Layers 2 and 4 review round…»: предупреждение об устаревании — ошибка теста, кроме двух, которые Docling
# 2.131 выдаёт сам о своих полях: на каждом разборе PDF он сериализует настройки в ключ кэша конвейера (вычисляемое
# force_full_page_ocr настроек распознавания), а при сборке конвейера PDF читает generate_table_images. Cleaner
# ни то, ни другое не задаёт (do_ocr=False, картинок нет) — переходить не на что; новое устаревшее появится здесь.
DOCLING_OWN_DEPRECATIONS = (
    "ignore:`force_full_page_ocr` is deprecated:DeprecationWarning",
    "ignore:This field is deprecated. Use `generate_page_images=True`:DeprecationWarning",
)
# Предел 30 с из pytest.ini — не для этого модуля: первый тест импортирует docling и transformers, а на загруженной
# dev-workstation холодный импорт шёл 33 с (25.10.2026), и pytest-timeout обрывал весь полный прогон.
pytestmark = [
    pytest.mark.integration, pytest.mark.filterwarnings("error::DeprecationWarning", *DOCLING_OWN_DEPRECATIONS),
    pytest.mark.timeout(120),
]
CANARY = "petrov.check@kontora-test.ru"
LINE = f"Сотрудник Петров Иван, почта {CANARY}, узел srv-check-01."


@pytest.fixture(scope="module")
def docling():
    models_dir = Path(os.environ.get("CLEANER_MODELS_DIR", Path(__file__).resolve().parents[1] / "models"))
    if not (models_dir / DOCLING_DIR).is_dir():
        pytest.fail(f"нет моделей Docling в {models_dir}: python -m cleaner models download --only docling")
    return Docling(models_dir / DOCLING_DIR)


def office_files() -> dict[str, bytes]:
    from docx import Document
    from openpyxl import Workbook
    from pptx import Presentation

    doc = Document()
    doc.add_paragraph(LINE)
    docx = io.BytesIO()
    doc.save(docx)
    book = Workbook()
    book.active.append(["Сотрудник", "Почта"])
    book.active.append(["Петров Иван", CANARY])
    xlsx = io.BytesIO()
    book.save(xlsx)
    deck = Presentation()
    slide = deck.slides.add_slide(deck.slide_layouts[5])
    slide.shapes.title.text = LINE
    pptx = io.BytesIO()
    deck.save(pptx)
    mail = EmailMessage()
    mail["Subject"] = "Проверка"
    mail["From"] = CANARY
    mail.set_content(LINE)
    return {
        "docx": docx.getvalue(), "xlsx": xlsx.getvalue(), "pptx": pptx.getvalue(),
        "html": f"<html><body><p>{LINE}</p></body></html>".encode("utf-8"), "eml": mail.as_bytes(),
    }


@pytest.mark.parametrize("kind", ["docx", "xlsx", "pptx", "html", "eml"])
def test_office_mail_and_web_documents_convert_offline(docling, kind, no_network):
    assert CANARY in docling.convert(office_files()[kind], kind)


def test_email_body_is_extracted_without_attachment_names_or_payloads(docling, no_network):
    mail = EmailMessage()
    mail["From"] = CANARY
    mail.set_content(LINE)
    mail.add_attachment(b"attachment-payload", maintype="application", subtype="octet-stream", filename="attachment-name.txt")
    attached = EmailMessage()
    attached.set_content("attached-email-body")
    mail.add_attachment(attached)
    result = Extractor(docling, lambda image, mime: "").extract("letter.eml", mail.as_bytes())
    assert CANARY in result.text and result.omitted_attachments == 2
    assert "attachment-payload" not in result.text and "attachment-name.txt" not in result.text
    assert "attached-email-body" not in result.text


@pytest.mark.parametrize("kind", ["docx", "xlsx", "pptx"])
def test_size_check_lets_ordinary_office_files_through_to_docling(docling, kind, no_network):
    """Проверка размера до Docling не отклоняет обычный файл, сохранённый python-docx, openpyxl и python-pptx."""
    assert CANARY in Extractor(docling, lambda image, mime: "").extract(f"file.{kind}", office_files()[kind]).text


def test_hidden_sheets_are_left_out_by_docling_and_counted(docling, no_network):
    """Находка «Small gaps…»: скрытый лист Docling кладёт в невидимый слой — текста нет, предупреждение нужно."""
    from openpyxl import Workbook

    book = Workbook()
    book.active.append(["Сотрудник", "Петров Иван"])
    for state in ("hidden", "veryHidden"):
        sheet = book.create_sheet(state)
        for _ in range(170):
            sheet.append(["Почта", CANARY])
        sheet.sheet_state = state
    data = io.BytesIO()
    book.save(data)
    result = Extractor(docling, lambda image, mime: "", max_chars=300).extract("book.xlsx", data.getvalue())
    assert ("Петров Иван" in result.text, CANARY in result.text, result.hidden_sheets) == (True, False, 2)


def text_estimate(data: bytes, kind: str) -> int:
    estimate = _Text(kind, max_chars=10**9)
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        for part in package.infolist():
            estimate.read(package, part)
    return estimate.chars


def rich_office_files() -> dict[str, bytes]:
    """Разметка документа и презентации: колонтитул, примечание, заметки, скрытый слайд и фигура, таблица на слайде."""
    from docx import Document
    from pptx import Presentation
    from pptx.util import Inches

    doc = Document()
    doc.sections[0].header.paragraphs[0].text = f"Колонтитул {CANARY}"
    doc.add_heading("Отчёт о проверке", 1)
    run = doc.add_paragraph("Обычный абзац, ").add_run(LINE)
    run.bold = True
    doc.add_comment(run, text="Примечание рецензента", author="Рецензент")
    doc.add_paragraph("Первый пункт", style="List Bullet")
    table = doc.add_table(rows=3, cols=3)
    for index, cell in enumerate(table._cells):
        cell.text = f"ячейка {index}"
    table.cell(0, 0).merge(table.cell(0, 1))
    doc.add_table(rows=1, cols=1).cell(0, 0).text = "единственная ячейка"
    docx = io.BytesIO()
    doc.save(docx)

    deck = Presentation()
    first = deck.slides.add_slide(deck.slide_layouts[1])
    first.shapes.title.text = "Итоги квартала"
    first.placeholders[1].text = f"{LINE}\nВторой пункт"
    first.notes_slide.notes_text_frame.text = "Заметки докладчика"
    hidden = first.shapes.add_textbox(Inches(1), Inches(5), Inches(4), Inches(1))
    hidden.text_frame.text = "Скрытая надпись"
    hidden._element.nvSpPr.cNvPr.set("hidden", "1")
    group = first.shapes.add_group_shape()
    group.shapes.add_textbox(Inches(1), Inches(6), Inches(4), Inches(1)).text_frame.text = "Надпись в группе"
    second = deck.slides.add_slide(deck.slide_layouts[5])
    second.shapes.title.text = "Таблица"
    grid = second.shapes.add_table(2, 2, Inches(1), Inches(2), Inches(6), Inches(2)).table
    grid.cell(0, 0).text = "ячейка слайда"
    deck.slides.add_slide(deck.slide_layouts[5]).shapes.title.text = "Скрытый слайд"
    deck.slides[2]._element.set("show", "0")
    pptx = io.BytesIO()
    deck.save(pptx)
    return {"docx": docx.getvalue(), "pptx": pptx.getvalue()}


@pytest.mark.parametrize("kind", ["docx", "pptx"])
def test_text_estimate_is_below_the_docling_markdown(docling, kind, no_network):
    """Находка «Small gaps…»: оценка длины до Docling — снизу, иначе обычный файл получил бы отказ
    «текст заведомо длиннее»."""
    data = rich_office_files()[kind]
    markdown = docling.convert(data, kind)
    assert 0 < text_estimate(data, kind) <= len("".join(markdown.split()))
    if kind == "docx":
        assert f"Колонтитул {CANARY}" in markdown


def test_mail_includes_cc_and_reply_address_but_not_blind_copy(docling, no_network):
    from email.message import EmailMessage

    mail = EmailMessage()
    mail["Subject"] = "Example"
    mail["From"] = "from@demo.example"
    mail["To"] = "to@demo.example"
    mail["Cc"] = "copy@demo.example"
    mail["Reply-To"] = "reply@demo.example"
    mail["Bcc"] = "hidden@demo.example"
    mail.set_content("Test")
    extracted = Extractor(docling, None).extract("file.eml", mail.as_bytes())
    assert "copy@demo.example" in extracted.text and "reply@demo.example" in extracted.text
    assert "hidden@demo.example" not in extracted.text and extracted.omissions == {"bcc": 1}


def test_hidden_office_content_is_omitted_but_order_and_headers_survive(docling, no_network):
    from docx import Document
    from docx.enum.style import WD_STYLE_TYPE
    from openpyxl import Workbook
    from pptx import Presentation

    def extract(document, ext):
        output = io.BytesIO()
        document.save(output)
        result = Extractor(docling, lambda *_: "").extract("file." + ext, output.getvalue())
        assert "Private" not in result.text
        assert result.text.index("Begin") < result.text.index("End")
        return result

    doc = Document()
    style = doc.styles.add_style("Draft", WD_STYLE_TYPE.CHARACTER)
    style.font.hidden = True
    paragraph = doc.add_paragraph("Begin ")
    paragraph.add_run("Private").font.hidden = True
    paragraph.add_run("Private", style)
    paragraph.add_run("End")
    assert extract(doc, "docx").omissions == {"runs": 2}

    deck = Presentation()
    for title in ("Begin", "Private", "End"):
        slide = deck.slides.add_slide(deck.slide_layouts[0])
        slide.shapes.title.text = title
        if title == "Private":
            slide._element.set("show", "0")
    assert extract(deck, "pptx").omissions == {"slides": [2]}

    book = Workbook()
    sheet = book.active
    sheet.title = "Begin"
    sheet.append(["Name", "Private", "Price"])
    sheet.append(["Chair", 17, 25])
    sheet.append(["Private", 50, 80])
    sheet.row_dimensions[3].hidden = True
    sheet.column_dimensions["B"].hidden = True
    book.create_sheet("End").append(["Chair", 30])
    result = extract(book, "xlsx")
    assert "Chair | 25" in result.text and result.omissions == {"rows": 1, "columns": 1}


def test_spreadsheet_stays_a_table(docling, no_network):
    markdown = docling.convert(office_files()["xlsx"], "xlsx")
    assert "Петров Иван" in markdown and "|" in markdown          # FR-2.3: таблица остаётся таблицей


def test_pdf_pages_convert_offline(docling, no_network):
    if sys.platform == "win32":
        from cleaner.ingest.windows_pdf import backend_class
        from docling.datamodel.base_models import InputFormat

        # Regression for native heap corruption in docling-parse's threaded Windows renderer (#357).
        assert docling._converter_once().format_to_options[InputFormat.PDF].backend is backend_class()
    pages = docling.pdf_pages(make_pdf([f"Contact {CANARY}.", "Second page."]), [1, 2])
    assert CANARY in pages[1] and "Second page." in pages[2]


def test_paragraph_continued_on_the_next_page_is_neither_lost_nor_repeated(docling, no_network):
    """Docling относит абзац, продолженный на следующей странице, к первой из них."""
    pages = docling.pdf_pages(make_pdf([f"Contact {CANARY}", "and his deputy"]), [1, 2])
    joined = "\n".join(pages.values())
    assert CANARY in joined and joined.count("and his deputy") == 1


def test_scan_with_a_digital_header_keeps_both_the_header_and_the_recognised_page(docling, no_network):
    """Аудит 2026-10-21, находка 1, на настоящем Docling: страница — цифровой заголовок длиннее 20 знаков и
    растровое изображение на 74 % площади. Раньше в текст попадал один заголовок, а распознавание не вызывалось."""
    header = "Visible header for the financial report"
    calls = []

    def ocr(image, mime):
        calls.append((mime, image[:8]))
        return f"Balance sheet, contact {CANARY}"

    result = Extractor(docling, ocr).extract("report.pdf", make_pdf([(header, 600), "Plain second page of the report"]))
    assert calls == [("image/png", b"\x89PNG\r\n\x1a\n")]
    assert result.text.count(header) == 1 and CANARY in result.text and "Plain second page" in result.text
    assert (result.ocr_pages, result.unread_pages, result.doubtful_pages) == ((1,), (), ())


def test_scan_already_recognised_by_the_scanner_is_read_from_its_invisible_layer(docling, no_network):
    """Распознанный сканером PDF: растр на всю страницу и невидимый слой (3 Tr) поверх него. Его текст даёт Docling
    за секунды, распознавание (72 с на страницу) не вызывается."""
    body = "\n".join(f"Scanned line {n}: contact {CANARY}, invoice 2026-{n:03d}, total {n * 100} rub" for n in range(8))
    calls = []

    def ocr(image, mime):
        calls.append(mime)
        return "recognised again"

    result = Extractor(docling, ocr).extract("scan.pdf", make_pdf([("", 600, body)], invisible=True))
    assert calls == [] and (result.ocr_pages, result.doubtful_pages) == ((), ())
    assert result.text.count(CANARY) == 8 and "Scanned line 7" in result.text


def test_damaged_office_file_is_refused(docling, no_network):
    with pytest.raises(ExtractError):
        docling.convert(b"PK\x03\x04broken", "docx")


def test_independent_html_body_and_alternative_in_mixed_message(docling, no_network):
    mixed = EmailMessage()
    mixed.make_mixed()
    alternative = EmailMessage()
    alternative.set_content("First plain text")
    alternative.add_alternative("<p>Excluded alternative</p>", subtype="html")
    other = EmailMessage()
    other.set_content("<p>Independent HTML with meeting time 13:15</p>", subtype="html")
    mixed.attach(alternative)
    mixed.attach(other)
    result = Extractor(docling, lambda image, mime: "").extract("mixed.eml", mixed.as_bytes())
    assert result.omitted_attachments == 0
    assert "Excluded alternative" not in result.text
    assert result.text.index("First plain text") < result.text.index("Independent HTML with meeting time 13:15")


def test_uncached_formulas_and_excel_display_formats(docling, no_network):
    from openpyxl import Workbook

    book = Workbook()
    sheet = book.active
    sheet.append(["Number", "Rate", "Total"])
    sheet.append([123, 0.7, "=A2*2"])
    sheet["A2"].number_format = "000000"
    sheet["B2"].number_format = "0.00%"
    hidden = book.create_sheet()
    hidden.sheet_state = "hidden"
    hidden["A1"] = "=1+1"
    output = io.BytesIO()
    book.save(output)
    result = Extractor(docling, lambda image, mime: "").extract("book.xlsx", output.getvalue())
    assert result.uncached_formulas == 1
    assert result.formatted_columns == (1, 2)


def test_pdf_uses_ocr_without_repeating_continuation(docling, no_network):
    data = make_pdf(["Order #989", "invoice", ("abcde", 601, "text")])
    result = Extractor(docling, lambda image, mime: "abcde\ntext").extract("report.pdf", data)
    assert result.text.count("abcde") == 1
    assert all(value in result.text for value in ("Order #989", "invoice", "text"))


def test_pdf_marks_disagreement_in_split_ocr_number(docling, no_network):
    data = make_pdf(["Invoice 194", "Amount 12,50 USD"])
    responses = iter(("Invoice 194", "Amount\n1250 USD"))
    result = Extractor(docling, lambda image, mime: next(responses)).extract("report.pdf", data, ocr_all=True)
    assert result.numeric_conflicts == (2,)
    assert "12,50 USD" in result.text and "1250 USD" in result.text


def test_hidden_footnotes_and_endnotes_are_removed_before_conversion():
    from docx import Document
    from docx.opc.constants import CONTENT_TYPE, RELATIONSHIP_TYPE
    from docx.opc.packuri import PackURI
    from docx.opc.part import Part
    from cleaner.ingest.visible import office

    doc = Document()
    doc.add_paragraph("Visible")
    for kind in ("footnote", "endnote"):
        xml = f"""<w:{kind}s xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
            <w:{kind} w:id="1"><w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>Private</w:t></w:r>
            <w:r><w:t>Visible</w:t></w:r></w:p></w:{kind}></w:{kind}s>"""
        part = Part(PackURI(f"/word/{kind}s.xml"), getattr(CONTENT_TYPE, "WML_" + kind.upper() + "S"),
                    xml.encode(), doc.part.package)
        doc.part.relate_to(part, getattr(RELATIONSHIP_TYPE, kind.upper() + "S"))
    output = io.BytesIO()
    doc.save(output)
    result, missing = office(output.getvalue(), "docx", lambda data, _: data)
    assert missing == {"runs": 2}
    with zipfile.ZipFile(io.BytesIO(result)) as archive:
        for name in ("word/footnotes.xml", "word/endnotes.xml"):
            data = archive.read(name)
            assert b"Private" not in data and b"Visible" in data


def test_powerpoint_hidden_groups_and_shapes_are_omitted(docling, no_network):
    from pptx import Presentation
    from pptx.oxml.ns import qn

    deck = Presentation()
    slide = deck.slides.add_slide(deck.slide_layouts[0])
    slide.shapes.title.text = "Visible"
    for grouped in (False, True):
        group = slide.shapes.add_group_shape()
        shape = group.shapes.add_textbox(0, 0, 1000000, 1000000)
        shape.text = "Private"
        target = group if grouped else shape
        target._element.find("*/" + qn("p:cNvPr")).set("hidden", "1")
    out = io.BytesIO()
    deck.save(out)
    result = Extractor(docling, None).extract("test.pptx", out.getvalue())
    assert result.omissions == {"shapes": 2}
    assert "Visible" in result.text and "Private" not in result.text


def test_excel_hidden_defaults_and_repeated_shared_strings():
    from openpyxl import Workbook
    from cleaner.ingest.visible import office

    book = Workbook()
    sheet = book.active
    sheet.sheet_format.zeroHeight = True
    sheet.append(["Private"])
    sheet.append(["Visible"])
    sheet.row_dimensions[2].height = 18
    sheet.column_dimensions["F"].hidden = True
    output = io.BytesIO()
    book.save(output)
    text, missing = office(output.getvalue(), "xlsx", None)
    assert "Visible" in text and "Private" not in text and missing == {"rows": 1}

    modified = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(output.getvalue())) as src, zipfile.ZipFile(modified, "w") as dst:
        ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        for name in src.namelist():
            data = src.read(name)
            if name == "[Content_Types].xml":
                data = data.replace(b"</Types>", b'<Override PartName="/xl/sharedStrings.xml" '
                                    b'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>')
            if name == "xl/worksheets/sheet1.xml":
                cells = "".join(f'<row r="{n}"><c r="A{n}" t="s"><v>0</v></c></row>' for n in range(1, 21))
                data = f'<worksheet xmlns="{ns}"><sheetData>{cells}</sheetData></worksheet>'.encode()
            dst.writestr(name, data)
        dst.writestr("xl/sharedStrings.xml", f'<sst xmlns="{ns}"><si><t>{"x" * 100}</t></si></sst>')
    with pytest.raises(ExtractError, match="Таблица слишком большая"):
        office(modified.getvalue(), "xlsx", None, max_chars=500)


def test_docling_disables_external_conversion_even_when_command_is_configured(docling, monkeypatch):
    from docling.backend.docx.drawingml import utils
    monkeypatch.setenv("DOCLING_LIBREOFFICE_CMD", "unavailable-example-command")
    docling._converter_once()
    assert utils.get_libreoffice_cmd() is None


@pytest.mark.parametrize("kind", ["anchor", "strict", "no_default_style"])
def test_word_visibility_accepts_compatible_packages(kind, no_network):
    from cleaner.ingest.visible import _word

    output = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(office_files()["docx"])) as source, zipfile.ZipFile(output, "w") as target:
        for name in source.namelist():
            data = source.read(name)
            if kind == "anchor" and name == "word/_rels/document.xml.rels":
                data = data.replace(b"</Relationships>", b'<Relationship Target="#bookmark" Id="rId900" '
                                    b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"/>'
                                    b'</Relationships>')
            if kind == "strict" and name.endswith((".xml", ".rels")):
                for family in (b"wordprocessingml", b"officeDocument"):
                    data = data.replace(b"http://schemas.openxmlformats.org/" + family + b"/2006/",
                                        b"http://purl.oclc.org/ooxml/" + family + b"/")
            if kind == "no_default_style" and name == "word/styles.xml":
                data = data.replace(b'w:default="1"', b'w:default="0"')
            target.writestr(name, data)
    assert _word(output.getvalue(), {}).paragraphs[0].text == LINE
