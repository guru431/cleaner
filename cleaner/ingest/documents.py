"""Разбор документов Docling без обращения к сети (раздел 9): модели — из каталога models_dir/docling."""
from __future__ import annotations

import logging
import sys
import threading
from collections.abc import Sequence
from pathlib import Path

from cleaner.ingest.extract import ExtractError
from cleaner.native import rust

log = logging.getLogger("cleaner.ingest")

THREADS = 4
_FORMATS = {"pdf": "PDF", "docx": "DOCX", "xlsx": "XLSX", "pptx": "PPTX", "html": "HTML", "eml": "EMAIL", "msg": "EMAIL"}


class Docling:
    def __init__(self, artifacts: Path):
        self.artifacts = artifacts
        self._converter = None
        self._lock = threading.Lock()        # загрузка один раз и разбор по одному: Docling потокобезопасности не обещает

    def _converter_once(self):
        if self._converter is None:
            if not self.artifacts.is_dir():
                raise ExtractError("Разбор документов недоступен: модели Docling не загружены (models download)")
            from docling.datamodel.accelerator_options import AcceleratorOptions
            from docling.datamodel.base_models import InputFormat
            from docling.datamodel.pipeline_options import PdfPipelineOptions
            from docling.document_converter import DocumentConverter, PdfFormatOption

            from docling.backend.docx.drawingml import utils
            # Keep document and vector image conversion inside the Cleaner process.
            utils.get_libreoffice_cmd = lambda *args, **kwargs: None
            options = PdfPipelineOptions(
                artifacts_path=self.artifacts, do_ocr=False, do_table_structure=True,
                accelerator_options=AcceleratorOptions(num_threads=THREADS, device="cpu"),
            )
            pdf_options = {"pipeline_options": options}
            if sys.platform == "win32":
                # docling-parse #357: MinGW renderer TLS destructors corrupt the Windows heap, даже если convert
                # вернул успех. PDFium уже используется извлечением и не задействует этот renderer.
                # https://github.com/docling-project/docling-parse/issues/357
                from cleaner.ingest.windows_pdf import backend_class

                pdf_options["backend"] = backend_class()
            self._converter = DocumentConverter(
                allowed_formats=[InputFormat[name] for name in sorted(set(_FORMATS.values()))],
                format_options={InputFormat.PDF: PdfFormatOption(**pdf_options)},
            )
        return self._converter

    def _document(self, data: bytes, kind: str):
        with self._lock:
            converter = self._converter_once()          # каталог моделей проверяется до импорта Docling
            from docling.datamodel.base_models import DocumentStream

            return rust.docling_document(data, kind, converter, DocumentStream, log, ExtractError)

    def convert(self, data: bytes, kind: str) -> str:
        return rust.docling_markdown(self._document(data, kind), kind)

    def pdf_pages(self, data: bytes, pages: Sequence[int], *, ocr_pages: Sequence[int] = ()) -> dict[int, str]:
        """Перенести продолжения на их физические страницы, если рядом с ними используется OCR."""
        return rust.docling_pages(self._document(data, "pdf"), list(pages), list(ocr_pages))
