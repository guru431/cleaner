"""Server page contracts across the native layer and the HTML/Studio adapters."""
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import HTTPException

from cleaner import service
from cleaner.core import pipeline
from cleaner.core.leakcheck import Leak
from cleaner.core.types import EntityType
from cleaner.eval import runner
from cleaner.ingest.extract import ExtractError
from cleaner.native import rust
from cleaner.web import i18n, render, routes_chats, routes_send, routes_settings
from tests.conftest import memory_repo as repo  # pytest fixture


def test_confirmation_projects_leaks_per_message_and_matches_manual_text():
    context = pipeline.OutgoingContext("chat", "provider", "model", "A&B\r\n", (
        pipeline.OutMessage("user", "🌿<one>"),
        pipeline.OutMessage("assistant", "'two'"),
    ))
    leaks = [(0, Leak(2, 5, None)), (-1, Leak(0, 3, None)), (0, Leak(1, 4, None))]
    preview = service.Preview(pipeline.Outgoing(context, leaks, 0, []), None, [])
    shown = routes_send._request(preview, [])
    assert shown["digest"] == context.digest()
    assert not shown["sendable"] and shown["leaks"] == 3
    assert ">A&amp;B</mark>" in shown["system"]
    assert ">&lt;one</mark>&gt;" in shown["messages"][0][1]
    assert shown["messages"][1][1] == "&#39;two&#39;"
    manual = routes_send._request(preview, [], manual=True)
    expected = "=== Инструкция ===\nA&B\n\n\n=== Вопрос ===\n🌿<one>\n\n=== Ответ модели ===\n'two'"
    assert manual["total"] == len(expected)
    assert manual["text"].striptags().split() == expected.split()
    preview.stale = True
    assert routes_send._request(preview, [], manual=True)["text"] is None


def test_rebuild_updates_only_changed_rows_and_send_requires_exact_selection():
    form = {"shown": "1,2,3,4,invalid", "initial": "1,2", "in-1": "yes", "in-4": "yes"}
    assert rust.request_selection(form, False) == ({1, 3}, {2, 3})
    with pytest.raises(HTTPException) as exc:
        rust.request_selection(form | {"exclude": "1,2"}, True)
    assert exc.value.status_code == 400
    assert rust.request_selection(form | {"exclude": "2,3"}, True)[1] == {2, 3}


def test_manual_copy_rolls_back_if_receipt_is_not_saved(api, app, repo, monkeypatch):
    client = api()
    chat = repo.create_chat(client.user_id, "Example")
    url = f"/api/v1/manual/chats/{chat}"
    assert client.post(url + "/texts", {"text": "first@example.org", "previous": None}).status_code == 202
    preview = client.get(url).json()["preview"]

    def fail(chat_id, receipt):
        assert repo.manual_transfer(chat_id) is not None
        raise RuntimeError("synthetic receipt error")

    with monkeypatch.context() as patch:
        patch.setattr(app.state.service, "remember_manual_request", fail)
        with pytest.raises(RuntimeError, match="synthetic receipt error"):
            rust.manual_copy(app.state, chat, preview["digest"], render)
    assert repo.manual_transfer(chat) is None and not repo.conn.in_transaction
    assert rust.manual_copy(app.state, chat, preview["digest"], render)["text"] == preview["text"]


def test_review_extraction_translates_excel_columns_and_reports_unread_pages_separately():
    meta = {"kind": "pdf", "pages": 6, "ocr_pages": [1, 2, 3, 5], "unread_pages": [5], "failed_pages": [6],
            "layers": ["ner"], "formatted_columns": [1, 26, 27, 702, 703, 16384]}
    shown = rust.review_extraction(meta, i18n.english, routes_chats.OCR_ALL,
                                   routes_chats.LAYER_NAMES, routes_chats.LAYER_LABELS)
    assert "A, Z, AA, ZZ, AAA, XFD" in shown["warnings"][0]
    assert "(pages: 1–3)" in shown["warnings"][1]
    assert "file text layer: 4" in shown["extraction"]
    assert len(shown["layer_notes"]) == 1 and "did not run" in shown["layer_notes"][0]


def test_pdfium_closes_nested_handles_on_invalid_geometry():
    closed = []
    text = SimpleNamespace(close=lambda: closed.append("text"))
    page = SimpleNamespace(close=lambda: closed.append("page"), get_textpage=lambda: text,
                           get_objects=lambda **opts: (), get_size=lambda: (9000, 4000))
    binding = SimpleNamespace(FPDF_PAGEOBJ_FORM=5, FPDF_PAGEOBJ_IMAGE=3)
    with pytest.raises(ExtractError, match="размер страницы"):
        rust.pdf_kinds([page], binding, RuntimeError, ExtractError, 8, (12000, .3, 1500))
    assert closed == ["text", "page"]


def test_entity_filter_is_opaque_and_bound_to_the_selected_chat(ivan, repo):
    chat, other = ivan.chat("First"), ivan.chat("Second")
    value = "synthetic + 🌿"
    response = ivan.post(f"/chats/{chat}/entities/search", type="TERM", search=value)
    assert response.status_code == 303
    address = response.headers["location"]
    assert "synthetic" not in address
    token, = parse_qs(urlsplit(address).query)["search"]
    assert rust.entity_filter(repo, chat, "TERM", token) == (EntityType.TERM, value)
    assert ivan.get(f"/chats/{other}/entities", search=token).status_code == 422
    assert ivan.get(f"/chats/{chat}/entities", search=token + "!").status_code == 422


def test_legacy_passport_keeps_class_order_and_translates_cli_comparisons():
    layer = {"classes": {"ФИО": [1, 3]}, "types": {}, "chars": [0, 0, 0], "overmasked": [0, 0]}
    report = {
        "measured_at": "2025-01-02T03:04:00Z", "fingerprint": "a" * 64, "unit": "entities", "examples": 3,
        "layers": {"1-3": layer, "1-4": layer | {"classes": {}}},
        "versions": {"code": "b" * 64, "settings": "c" * 64},
        "drops": ["слои 1-3, «ФИО»: ложных срабатываний было 1, стало 4"], "unchecked": ["other note"],
    }
    data = rust.passport_page("gold:control", report, "previous", i18n.english, True,
                              (runner, [("ФИО", None, .95)], {}), routes_settings._quality_tables)
    assert data["changed"] and data["fingerprint"] == "a" * 12
    assert data["classes"][0]["recalls"] == [runner.confidence(1, 3), "—"]
    assert data["misses"] == [("1-3", "ФИО", 2, runner.confidence(1, 3))]
    assert data["drops"] == ["layers 1-3, “Full names”: false positives rose from 1 to 4"]
    assert data["unchecked"] == ["other note"]
