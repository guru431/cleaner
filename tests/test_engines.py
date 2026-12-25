import io
import json
import zipfile

import httpx
import pytest

from cleaner import models
from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.llm import SCHEMA
from cleaner.core.types import ChatState
from cleaner.engines import Engines, LocalSettings, local_settings, save_local_settings
from cleaner.ingest.extract import ExtractError


def test_local_settings_have_defaults_and_round_trip(repo):
    assert local_settings(repo) == LocalSettings()
    wanted = LocalSettings(
        "https://10.20.0.10:30000/v1", "qwen-27b-fast", frozenset({"llm.corp.example"}), False, "tencent/HunyuanOCR",
    )
    save_local_settings(repo, wanted)
    assert local_settings(repo) == wanted
    with pytest.raises(ValueError):
        save_local_settings(repo, LocalSettings("https://api.example.com/v1", "m"))
    assert local_settings(repo) == wanted


def test_client_needs_the_key_from_the_environment(repo, tmp_path):
    with pytest.raises(DetectorError, match="CLEANER_GATEWAY_KEY"):
        Engines(repo, tmp_path, environ={}).client()
    engines = Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "k-test"})
    first = engines.client()
    # По умолчанию — модель без рассуждений: qwen-27b не укладывает ответ слоя 5 в 2048 токенов (проверка E этапа 4).
    assert first.config.model == "qwen-27b-fast" and engines.client() is first
    repo.set_setting("local_llm.model", "qwen-27b")
    assert engines.client().config.model == "qwen-27b"


def test_client_refuses_an_address_that_became_public(repo, tmp_path):
    repo.set_setting("local_llm.url", "https://api.example.com/v1")          # мимо формы — например, правкой базы
    with pytest.raises(DetectorError, match="отклонён"):
        Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "k"}).client()


def test_status_says_whether_the_key_is_set_but_not_its_value(repo, tmp_path):
    (tmp_path / models.RUBERT_DIR).mkdir()
    status = Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "k-secret"}).status()
    assert status["key"] is True and "k-secret" not in repr(status)
    assert status["models"][models.RUBERT_DIR] is True and status["models"][models.GLINER_DIR] is False


def test_extractor_sends_scans_to_the_gateway(repo, tmp_path):
    seen = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, json={"markdown": "распознано", "chars": 10})

    engines = Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "k"}, transport=httpx.MockTransport(handler))
    result = engines.extractor().extract("scan.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)
    assert (result.text, result.ocr_pages, seen) == ("распознано", (1,), ["/pages/ocr"])


def test_extractor_sends_scans_to_the_vision_model_from_the_settings(repo, tmp_path):
    seen = []

    def handler(request):
        seen.append((request.url.path, json.loads(request.content)["model"]))
        return httpx.Response(200, json={"choices": [{"message": {"content": "распознано"}, "finish_reason": "stop"}]})

    repo.set_setting("local_llm.ocr_model", "tencent/HunyuanOCR")
    engines = Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "k"}, transport=httpx.MockTransport(handler))
    result = engines.extractor().extract("scan.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)
    assert (result.text, seen) == ("распознано", [("/pages/ocr", "tencent/HunyuanOCR")])


def test_documents_need_their_models(repo, tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", "<document/>")
    with pytest.raises(ExtractError, match="модели Docling не загружены"):
        Engines(repo, tmp_path, environ={}).extractor().extract("a.docx", buffer.getvalue())


def test_spreadsheet_is_measured_against_the_configured_text_limit(repo, tmp_path):
    """Таблица, текст которой заведомо длиннее max_text_chars, получает отказ до Docling (моделей здесь нет)."""
    sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">'
             + "<c><v>1</v></c>" * 11 + "</row></sheetData></worksheet>")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", sheet)
    with pytest.raises(ExtractError, match="длиннее 30 знаков"):
        Engines(repo, tmp_path, environ={}, max_text_chars=30).extractor().extract("t.xlsx", buffer.getvalue())
    with pytest.raises(ExtractError, match="модели Docling не загружены"):
        Engines(repo, tmp_path, environ={}, max_text_chars=33).extractor().extract("t.xlsx", buffer.getvalue())


def test_layer_5_goes_to_the_gateway_with_the_configured_model(repo, tmp_path):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"items": []}'}, "finish_reason": "stop"}]})

    repo.set_setting("local_llm.model", "qwen-27b-fast")
    engines = Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "k"}, transport=httpx.MockTransport(handler))
    assert engines.llm().find("текст", "текст", ChatState("c", bytes(32))) == []
    assert bodies[0]["model"] == "qwen-27b-fast" and bodies[0]["response_format"]["json_schema"]["schema"] == SCHEMA


def test_layer_4_needs_its_models(repo, tmp_path):
    with pytest.raises(DetectorError, match="модели не загружены"):
        Engines(repo, tmp_path, environ={}).ner()
