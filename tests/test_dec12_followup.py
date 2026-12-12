"""Synthetic regressions for the Cleaner follow-up backlog."""
import hashlib
import re
from dataclasses import replace

import pytest

from cleaner.core.detect.dictionary import inflected
from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.types import DictEntry, EntityType as T, Settings
from cleaner.eval import runner
from cleaner.ingest import textfiles
from cleaner.service import ChatService
from cleaner.storage import db
from cleaner.web.app import create_app


@pytest.mark.parametrize("filename", [".env.production", ".env.local"])
def test_env_variants_preserve_strict_multipart_option(boss, repo, filename):
    chat = boss.chat()
    reply = boss.client.post(f"/chats/{chat}/upload", files=[
        ("file", (filename, b"MODE=demo", "application/octet-stream")),
    ], data={"csrf": boss.csrf, "strict-0": "yes"})
    assert reply.status_code == 303
    item, = repo.items(chat)
    assert item.strict_config and item.sanitized == "MODE=<SECRET_1>"


def test_startup_gate_allows_probe_and_refuses_writes(tmp_path, monkeypatch, repo, engines, jobs):
    from fastapi.testclient import TestClient

    gate = tmp_path / "startup-check"
    gate.write_text("", encoding="utf-8")
    monkeypatch.setenv("CLEANER_STARTUP_GATE", str(gate))
    app = create_app(repo, repo.clock, engines=engines, jobs=jobs, secure_cookies=False)
    with TestClient(app) as client:
        assert client.get("/login").status_code == 200
        assert client.get("/static/app.css").status_code == 503
        reply = client.post("/login")
        assert reply.status_code == 503 and reply.headers["retry-after"] == "5"
        gate.unlink()
        assert client.get("/static/app.css").status_code == 200
        assert client.post("/login").status_code == 403


def test_reference_form_binds_metadata_and_blocks_a_second_assignment(boss, repo):
    chat = boss.chat()
    boss.post(f"/chats/{chat}/input", text="Alpha")
    item, = repo.items(chat)
    url = f"/chats/{chat}/items/{item.id}"
    assert boss.post(url + "/gold", purpose="tuning", source="BatchA", repeated="yes").status_code == 303
    digest = re.search(r'name="gold_digest" value="([^"]+)"', boss.get(url).text).group(1)
    assert boss.post(url + "/gold", purpose="tuning", source="BatchA", word_forms="yes", gold_digest=digest).status_code == 303
    assert boss.post(url + "/gold", purpose="tuning", source="BatchB", gold_digest=digest).status_code == 400
    assert repo.gold()[0].metadata["checks"] == ["word_forms"]
    repo_user = repo.chat(chat).user_id
    ChatService(repo).replace_manual_text(chat, repo_user, item.id, "Alpha II", hashlib.sha256(b"Alpha").hexdigest())
    assert boss.post(url + "/gold", purpose="control", source="BatchB").status_code == 400
    assert len(repo.gold()) == 1


def test_delete_confirmation_requires_current_reference_links(boss, repo):
    chat = boss.chat()
    response = boss.get(f"/chats/{chat}")
    revision = re.search(r'name="gold_revision" value="([^"]+)"', response.text).group(1)
    boss.post(f"/chats/{chat}/input", text="test")
    item, = repo.items(chat)
    boss.post(f"/chats/{chat}/items/{item.id}/gold", purpose="tuning")
    post = boss.post(f"/chats/{chat}/delete", confirm="yes", gold_revision=revision)
    assert "gold_changed=1" in post.headers["location"]
    assert repo.chat(chat) is not None
    assert "Состав эталона изменился" in boss.get(post.headers["location"]).text


def test_csv_positions_and_bad_quotes(boss, repo):
    url = "/settings/dictionary/import"
    form = {"list": "never", "delimiter": "comma", "column_index": "1"}
    preview = boss.post(url, csv="Login, Login\nA,B\nC,D\nE\nX,B\nV,\n", action="preview", **form)
    assert preview.status_code == 200
    assert all(value in preview.text for value in ("Поле отсутствует", "Повтор в файле", "Пустая ячейка"))
    assert boss.post(url, csv='Login,Login\nA,B\n"C,D', action="preview", **form).status_code == 400
    boss.post(url, csv="Login, Login\nA,B\nC,D", action="save", **form)
    assert [row.value for row in repo.dictionary()] == ["B", "D"]


def test_dictionary_undo_restores_priority_and_empty_import_keeps_it(repo):
    from cleaner import settings_impact

    owner = repo.create_user("test-admin", "hash", "admin")
    earlier = repo.add_dictionary("always", "XTERMONE", T.TERM)
    repo.add_dictionary("always", "XTERMTWO", T.TERM, ("XTERMONE",))
    before = repo.settings()
    receipt = settings_impact.preview(repo, owner, {"kind": "delete", "id": earlier})["receipt"]
    settings_impact.apply(repo, owner, receipt)
    assert settings_impact.preview(repo, owner, {"kind": "add", "rows": [], "import": True})["receipt"] is None
    receipt = settings_impact.preview(repo, owner, {"kind": "undo"})["receipt"]
    settings_impact.apply(repo, owner, receipt)
    assert repo.settings().always == before.always
    reordered = replace(before, always=before.always[::-1])
    assert runner.settings_fingerprint(before, repo.global_key) != runner.settings_fingerprint(reordered, repo.global_key)


@pytest.mark.parametrize("source,preserved", [
    ("тел. +81 3 1234 5678", "тел. <PHONE_1>"),
    ("+33 1 23 45 67 89", "<PHONE_1>"),
    ("тел. +7 (901) 123-45-67 2026 г.", "тел. <PHONE_1> 2026 г."),
    ("Система породила 12.02.2020 заявку.", "Система породила 12.02.2020 заявку."),
    ("СТС 77 АА 123456 и СТС 77 ВВ 123456", "СТС <PASSPORT_1> и СТС <PASSPORT_2>"),
])
def test_number_boundaries_and_series(state, settings, source, preserved):
    assert sanitize(state, source, settings).sanitized == preserved


def test_dictionary_forms_preserve_case_and_lexeme():
    assert "Сергееву Андрею Павловичу" in inflected(T.PERSON, "СЕРГЕЕВ АНДРЕЙ ПАВЛОВИЧ")
    assert "Высшей школы аналитики" in inflected(T.ORG, "Высшая школа аналитики")
    assert "Лучшей команды" in inflected(T.ORG, "Лучшая команда")


def test_input_tolerant_label_cannot_collide_with_new_label(state, settings):
    result = sanitize(state, "Hi foo@example.org and PERSON_1 and &LT;EMAIL_1&GT;", settings)
    assert "<EMAIL_2>" in result.sanitized
    output = restore(state, "&#60;EMAIL_2&#62; [[BOGUS_34]]", settings)
    assert output.text == "foo@example.org [[BOGUS_34]]"
    assert output.counters["unknown"] == 1


def test_email_alias_matches_percent_encoding_and_ordinary_mac_punctuation(state):
    settings = Settings(always=(DictEntry(T.EMAIL, "boss@example.org", ("mail@example.org",)),))
    result = sanitize(state, "boss@example.org mail%40example.org 001a.2b3c.4d5e, 0200.0000.0001.", settings)
    assert result.sanitized.startswith("<EMAIL_1> <EMAIL_1>")
    first, second = [span.surrogate for span in result.spans if "." in span.surrogate]
    assert first != second
    assert restore(state, first + ".", settings).text == "001a.2b3c.4d5e."


def test_legacy_encodings_and_truncated_bom():
    assert textfiles.decode("Счёт №1".encode("cp866")) == "Счёт №1"
    assert textfiles.decode("Сумма;Цена\n1\u00a0000;2\u00a0000".encode("utf-32")) == "Сумма;Цена\n1\u00a0000;2\u00a0000"
    warnings = set()
    assert textfiles.decode("Сотрудник".encode("utf-8-sig")[:-1], warnings=warnings) == "Сотрудни"
    assert warnings == {"truncated_utf8"}


def test_missing_backup_columns_even_with_current_version(repo):
    repo.conn.execute("ALTER TABLE items DROP COLUMN notices")
    with pytest.raises(db.SchemaError, match=r"items\.notices"):
        db.verify_structure(repo.conn, db.SCHEMA_VERSION)
