"""JSON-API для программ (FR-13, план 5А): ключ доступа, ошибки JSON, чаты, очистка, восстановление, правки."""
from concurrent.futures import Executor, Future
from email.message import EmailMessage

import pytest

from cleaner.core.types import EntityType as T
from cleaner.core.types import Policy
from cleaner.storage.repo import Item, Repository
from cleaner.web.jobs import Jobs
from tests.conftest import memory_repo as repo  # pytest fixture

TEXT = "Пишите i.ivanov@contoso.ru, проект Заря-Восток"


def chat(api, **body) -> str:
    response = api.post("/api/v1/chats", json=body)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def clean(api, chat_id: str, text: str = TEXT, **body):
    return api.post(f"/api/v1/chats/{chat_id}/texts", json={"text": text, **body})


def test_no_key_is_401_json(api):
    program = api()
    response = program.client.get("/api/v1/chats")
    assert response.status_code == 401
    assert response.json() == {"error": {"code": "invalid_key", "message": "Нужен действующий ключ доступа"}}


def test_manual_handoff_prevents_other_writes_until_cancelled(api, repo):
    program = api()
    chat_id = chat(program)
    state, _ = repo.load_state(chat_id)
    repo.save_manual_transfer(chat_id, "handoff", "digest", 0, state)
    assert clean(program, chat_id).status_code == 409
    files = {"file": ("text.txt", b"sample")}
    assert program.post(f"/api/v1/chats/{chat_id}/files", files=files).status_code == 409
    assert not repo.items(chat_id)
    assert repo.consume_manual_transfer(chat_id, "handoff")
    assert clean(program, chat_id).status_code == 200


def test_stopping_an_already_finished_answer_is_idempotent(api, repo):
    program = api()
    chat_id = chat(program)
    item = Item("finished-answer", 0, "answer", "Сохранено", None, source="api", status="done")
    repo.add_item(chat_id, item)
    for _ in range(2):
        assert program.post(f"/api/v1/chats/{chat_id}/answers/{item.id}/stop").status_code == 204
    assert repo.item(chat_id, item.id).original == "Сохранено"


def test_stop_explains_why_a_nonstreaming_local_answer_cannot_be_stopped(api, repo):
    program = api()
    chat_id = chat(program)
    item = Item("local-answer", 0, "answer", "", None, source="local", status="running")
    repo.add_item(chat_id, item)
    response = program.post(f"/api/v1/chats/{chat_id}/answers/{item.id}/stop")
    assert response.status_code == 409
    assert "Локальный ответ без потока" in response.json()["error"]["message"]
    assert repo.item(chat_id, item.id).status == "running"


@pytest.mark.parametrize("source", ["text", "file"])
def test_api_can_request_strict_env_cleanup(api, repo, source):
    program = api()
    chat_id = chat(program)
    text = "COLOR=tealmint\n# private color configuration"
    if source == "text":
        result = clean(program, chat_id, text, strict_config=True)
    else:
        uploaded = program.post(f"/api/v1/chats/{chat_id}/files", data={"strict_config": "yes"},
                                files={"file": (".env", text.encode())})
        assert uploaded.status_code == 202
        result = program.get(f"/api/v1/chats/{chat_id}/items/{uploaded.json()['item_id']}")
    data = result.json()
    assert data["deliverable"] and "COLOR=<SECRET_1>" in data["sanitized"]
    assert "tealmint" not in data["sanitized"] and "private color configuration" not in data["sanitized"]
    assert repo.item(chat_id, data["item_id"]).strict_config


def test_api_reports_extraction_counts_and_only_successful_ocr_pages(api, repo):
    program = api()
    chat_id = chat(program)
    details = {"pages": 7, "ocr_pages": [1, 2], "unread_pages": [2], "failed_pages": [3], "doubtful_pages": [4],
               "hidden_sheets": 2, "images": 3, "omitted_attachments": 4}
    item = repo.add_item(chat_id, Item("document", 0, "input", "Test", "Test", source="file",
                                      meta=details | {"private": "irrelevant"}))
    data = program.get(f"/api/v1/chats/{chat_id}/items/{item.id}").json()
    assert {field: data[field] for field in details} == details | {"ocr_pages": [1]}
    assert "private" not in data


def test_rule_without_preview_survives_a_concurrent_text(api, repo, monkeypatch):
    from cleaner.service import ChatService

    program = api()
    chat_id = chat(program)
    clean(program, chat_id)
    original = repo.commit_chat
    interleaved = []

    def commit(*args, **kwargs):
        if not interleaved:
            interleaved.append(True)
            ChatService(repo).add_input(chat_id, repo.chat(chat_id).user_id, "ещё один текст")
        return original(*args, **kwargs)

    monkeypatch.setattr(repo, "commit_chat", commit)
    response = program.post(f"/api/v1/chats/{chat_id}/rules", json={"action": "unmask", "value": "i.ivanov@contoso.ru"})
    assert response.status_code == 200, response.text
    assert response.json() == {"changed": 1}


def test_status_poll_does_not_decrypt_the_item(repo, monkeypatch):
    from cleaner.web.routes_api import _status
    from types import SimpleNamespace
    from cleaner.service import ChatService

    user = repo.create_user("anna", "hash", "user")
    chat_id = repo.create_chat(user, "Чат")
    item = ChatService(repo).add_input(chat_id, user, "почта one@contoso.ru")
    monkeypatch.setattr(repo, "_item", lambda *args: pytest.fail("status polling decrypted the item"))
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(repo=repo)))
    assert _status(request, chat_id, item.id) == "done"
    assert _status(request, chat_id, "missing") is None


def test_session_cookie_does_not_open_the_api(ivan):
    response = ivan.get("/api/v1/chats")
    assert response.status_code == 401 and response.json()["error"]["code"] == "invalid_key"


def test_key_in_either_header_with_spaces_works(api):
    program = api()
    assert program.client.get("/api/v1/chats", headers={"X-Cleaner-Key": f"  {program.key} "}).status_code == 200
    assert program.client.get("/api/v1/chats", headers={"Authorization": f"Bearer {program.key}"}).status_code == 200


def test_malformed_keys_are_401_not_500(api):
    client = api().client
    for headers in (
        {"X-Cleaner-Key": "ck_"}, {"Authorization": "Bearer"}, {"X-Cleaner-Key": "x" * 5000},
        {"Authorization": "Basic aXZhbjpwYXJvbA=="},
    ):
        response = client.get("/api/v1/chats", headers=headers)
        assert response.status_code == 401, headers
        assert response.json()["error"]["code"] == "invalid_key"


def test_wrong_keys_are_throttled_by_address(api, repo, clock):
    program = api()
    wrong = {"X-Cleaner-Key": "ck_" + "Z" * 43}
    for _ in range(5):
        assert program.client.get("/api/v1/chats", headers=wrong).status_code == 401
    refused = program.client.get("/api/v1/chats", headers=wrong)
    assert refused.status_code == 429 and refused.headers["retry-after"] == "1"
    assert refused.json()["error"]["code"] == "rate_limited"
    assert program.get("/api/v1/chats").status_code == 200
    assert program.client.get("/api/v1/chats", headers=wrong).status_code == 429
    clock.advance(seconds=1)
    assert program.get("/api/v1/chats").status_code == 200
    assert len(repo.audit_events("api_auth_failed")) == 5


def test_revoked_key_and_disabled_owner_are_refused(api, repo):
    revoked, owner = api("ivan"), api("petr")
    assert repo.disable_api_key(revoked.key_id)
    assert revoked.get("/api/v1/chats").status_code == 401
    assert owner.get("/api/v1/chats").status_code == 200
    repo.set_disabled(owner.user_id, True)
    assert owner.get("/api/v1/chats").status_code == 401


def test_chats_are_created_listed_and_deleted_by_their_owner_only(api, repo: Repository):
    ivan, petr = api("ivan"), api("petr")
    chat_id = chat(ivan, title="Отчёт")
    assert [(c["id"], c["title"]) for c in ivan.get("/api/v1/chats").json()] == [(chat_id, "Отчёт")]
    assert set(ivan.get("/api/v1/chats").json()[0]) == {"id", "title", "updated_at"}
    assert petr.get("/api/v1/chats").json() == []
    assert petr.delete(f"/api/v1/chats/{chat_id}").status_code == 404
    assert ivan.delete(f"/api/v1/chats/{chat_id}").status_code == 204
    assert ivan.get("/api/v1/chats").json() == []
    assert [e.details for e in repo.audit_events("chat_created")] == [{"via": "api"}]
    assert [e.details for e in repo.audit_events("chat_deleted")] == [{"via": "api"}]


def test_created_chat_gets_default_title_layers_and_label_style(api, app, repo):
    program = api()
    chat_id = chat(program, label_style="square", layers={"ner": False})
    assert app.state.service.layers(chat_id)["ner"] is False
    assert repo.load_state(chat_id)[0].label_style == "square"
    assert repo.chat(chat_id).title == "API 14.10.2026 09:00"


@pytest.mark.parametrize("event", ["layer_changed", "chat_created"])
def test_chat_creation_rolls_back_layers_and_audit_on_write_failure(api, repo, event):
    program = api()
    repo.conn.execute(f"""
        CREATE TEMP TRIGGER fail_chat BEFORE INSERT ON audit
        WHEN NEW.event = '{event}'
        BEGIN SELECT RAISE(ABORT, 'storage unavailable'); END
    """)
    response = program.post("/api/v1/chats", json={"layers": {"ner": False, "llm": True}})
    assert response.status_code == 500
    assert not repo.conn.in_transaction
    assert repo.chats(program.user_id) == []
    assert not repo.audit_events("layer_changed") and not repo.audit_events("chat_created")


def test_api_errors_are_json_without_request_values(api):
    program = api()
    responses = [
        program.post("/api/v1/chats", content=b"{", headers={"Content-Type": "application/json"}),
        program.post("/api/v1/chats", json={"title": 12345, "label_style": "Заря-Восток"}),
        program.get("/api/v1/nope"),
    ]
    assert [r.status_code for r in responses] == [422, 422, 404]
    for response in responses:
        assert response.headers["content-type"].startswith("application/json")
        assert "Заря-Восток" not in response.text and "12345" not in response.text
        assert response.json()["error"]["code"] == {422: "invalid_input", 404: "not_found"}[response.status_code]


# --- очистка текста и файла (задача 3) -----------------------------------------------------


def test_text_is_cleaned_with_replacements_in_original_positions(api):
    program = api()
    response = clean(program, chat(program))
    assert response.status_code == 200, response.text
    result = response.json()
    assert (result["status"], result["deliverable"], result["leaks"], result["blocked"]) == ("done", True, 0, 0)
    assert "i.ivanov@contoso.ru" not in result["sanitized"] and "<EMAIL_1>" in result["sanitized"]
    assert result["replacements"]
    for replacement in result["replacements"]:
        assert TEXT[replacement["start"]:replacement["end"]] and replacement["replacement"] in result["sanitized"]
    [email] = [r for r in result["replacements"] if r["type"] == "EMAIL"]
    assert (TEXT[email["start"]:email["end"]], email["replacement"]) == ("i.ivanov@contoso.ru", "<EMAIL_1>")
    assert set(result) == {"item_id", "status", "deliverable", "sanitized", "replacements", "notices", "leaks", "blocked"}


class Deferred(Executor):
    """Исполнитель, который копит задания до run_all(): текст остаётся в очереди, пока тест не отпустит его."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def submit(self, fn, /, *args, **kwargs):
        self.calls.append((fn, args, kwargs))
        return Future()

    def run_all(self) -> None:
        calls, self.calls = self.calls, []
        for fn, args, kwargs in calls:
            fn(*args, **kwargs)


class TestSlowJobs:
    @pytest.fixture
    def deferred(self) -> Deferred:
        return Deferred()

    @pytest.fixture
    def jobs(self, deferred) -> Jobs:
        return Jobs(deferred)

    def test_slow_text_returns_202_and_is_polled(self, api, deferred):
        program = api()
        chat_id = chat(program)
        response = clean(program, chat_id, wait=0)
        assert response.status_code == 202 and response.json()["status"] == "queued"
        item_id = response.json()["item_id"]
        assert set(response.json()) == {"item_id", "status"}
        polled = program.get(f"/api/v1/chats/{chat_id}/items/{item_id}")
        assert (polled.status_code, polled.json()) == (200, {"item_id": item_id, "status": "queued"})
        deferred.run_all()
        done = program.get(f"/api/v1/chats/{chat_id}/items/{item_id}").json()
        assert done["status"] == "done" and "<EMAIL_1>" in done["sanitized"]

    def test_deleted_chat_while_queued_is_404(self, api, deferred, repo):
        program = api()
        chat_id = chat(program)
        item_id = clean(program, chat_id, wait=0).json()["item_id"]
        assert program.delete(f"/api/v1/chats/{chat_id}").status_code == 204
        response = program.get(f"/api/v1/chats/{chat_id}/items/{item_id}")
        assert response.status_code == 404 and response.json()["error"]["code"] == "not_found"
        deferred.run_all()
        assert repo.audit_events("error") == []


def test_blocked_text_is_not_delivered(api, repo):
    repo.set_policy(T.EMAIL, Policy.BLOCK)
    program = api()
    result = clean(program, chat(program)).json()
    assert (result["status"], result["deliverable"]) == ("done", False)
    assert "sanitized" not in result and result["blocked"] >= 1


def test_failed_text_reports_the_reason(api, engines):
    engines.unavailable = "модели не загружены"
    program = api()
    result = clean(program, chat(program, layers={"ner": True})).json()
    assert result["status"] == "failed" and "модели не загружены" in result["error"]
    assert "sanitized" not in result


def test_text_limits_are_json_errors(api):
    program = api()
    chat_id = chat(program)
    responses = [clean(program, chat_id, ""), clean(program, chat_id, "   "), clean(program, chat_id, "я" * 500_001)]
    assert [r.status_code for r in responses] == [422, 422, 413]
    assert [r.json()["error"]["code"] for r in responses] == ["invalid_input", "invalid_input", "request_too_large"]
    assert responses[0].json()["error"]["message"] == "Пустой текст"


def test_strings_that_are_not_utf_8_are_422_not_500(api, repo):
    """Ревью 5А: «\\ud800» — допустимый JSON, но не текст: строка без пары не кодируется в UTF-8 для шифрования."""
    program = api()
    chat_id = chat(program)
    item_id = clean(program, chat_id).json()["item_id"]
    for path, body in (
        ("/api/v1/chats", '{"title": "Отчёт \\ud800"}'),
        (f"/api/v1/chats/{chat_id}/texts", '{"text": "abc \\ud800 def"}'),
        (f"/api/v1/chats/{chat_id}/restore", '{"text": "Ответ \\udfff"}'),
        (f"/api/v1/chats/{chat_id}/rules", f'{{"action": "mask", "value": "x\\ud800", "type": "TERM", "item_id": "{item_id}"}}'),
    ):
        response = program.post(path, content=body.encode("utf-8"), headers={"Content-Type": "application/json"})
        assert (response.status_code, response.json()["error"]["code"]) == (422, "invalid_input"), path
    assert repo.audit_events("error") == []


def test_wait_out_of_range_is_422(api):
    program = api()
    chat_id = chat(program)
    assert [clean(program, chat_id, wait=w).status_code for w in (-1, 61)] == [422, 422]


def test_items_of_other_chats_and_users_are_404(api, app):
    ivan, petr = api("ivan"), api("petr")
    first, second = chat(ivan), chat(ivan)
    item_id = clean(ivan, first).json()["item_id"]
    answer = app.state.service.add_answer(first, ivan.user_id, "Ответ: <EMAIL_1>")
    assert ivan.get(f"/api/v1/chats/{first}/items/{item_id}").status_code == 200
    for program, path in (
        (ivan, f"/api/v1/chats/{second}/items/{item_id}"),
        (petr, f"/api/v1/chats/{first}/items/{item_id}"),
        (ivan, f"/api/v1/chats/{first}/items/{answer.id}"),
        (ivan, f"/api/v1/chats/{first}/items/нет"),
    ):
        response = program.get(path)
        assert response.status_code == 404, path
        assert response.json()["error"]["code"] == "not_found"
    assert clean(petr, first).status_code == 404


def test_foreign_upload_is_refused_before_reading_the_file(api, monkeypatch):
    from cleaner.web import deps

    owner, other = api("ivan"), api("petr")
    chat_id = chat(owner)

    async def unexpected(*args):
        pytest.fail("A foreign upload was read")

    monkeypatch.setattr(deps, "_read_upload", unexpected)
    response = other.post(f"/api/v1/chats/{chat_id}/files", files={"file": ("note.txt", b"sample")})
    assert response.status_code == 404


def test_file_is_queued_and_its_result_polled(api):
    program = api()
    chat_id = chat(program)
    response = program.post(f"/api/v1/chats/{chat_id}/files", files={"file": ("note.txt", "Почта doc@x.example".encode())})
    assert response.status_code == 202, response.text
    result = program.get(f"/api/v1/chats/{chat_id}/items/{response.json()['item_id']}").json()
    assert result["status"] == "done" and "doc@x.example" not in result["sanitized"]


def test_small_upload_with_large_configured_maximum(api, app):
    app.state.max_file_bytes = 128 * 1024 * 1024
    program = api()
    chat_id = chat(program)
    result = program.post(f"/api/v1/chats/{chat_id}/files", files={"file": ("note.txt", b"a")})
    assert result.status_code == 202
    assert program.get(f"/api/v1/chats/{chat_id}/items/{result.json()['item_id']}").json()["sanitized"] == "a"


def test_email_attachment_count_is_visible_without_names(api, ivan, repo):
    program = api("ivan")
    chat_id = chat(program)
    mail = EmailMessage()
    mail.set_content("See the attachment.")
    mail.add_alternative("<p>See the attachment.</p>", subtype="html")
    mail.add_attachment(b"hidden-payload", maintype="application", subtype="octet-stream", filename="hidden-name.txt")
    nested = EmailMessage()
    nested.set_content("A forwarded message")
    nested.add_attachment(b"nested", maintype="application", subtype="octet-stream", filename="nested.txt")
    mail.add_attachment(nested)
    uploaded = program.post(f"/api/v1/chats/{chat_id}/files", files={"file": ("mail.eml", mail.as_bytes())})
    assert uploaded.status_code == 202, uploaded.text
    item_id = uploaded.json()["item_id"]
    result = program.get(f"/api/v1/chats/{chat_id}/items/{item_id}")
    assert result.json()["omitted_attachments"] == 2
    review = ivan.get(f"/chats/{chat_id}/items/{item_id}").text
    assert "Вложений письма вне очищенного текста — 2" in review
    assert "Загрузите нужные вложения отдельными файлами" in review
    assert "вложений — 2" in ivan.get(f"/chats/{chat_id}").text
    for value in ("hidden-name.txt", "hidden-payload", "nested.txt"):
        assert value not in str(repo.item(chat_id, item_id).meta)
        assert value not in result.text and value not in review


def test_file_over_the_limit_is_413(api, app):
    app.state.max_file_bytes = 1024
    program = api()
    response = program.post(f"/api/v1/chats/{chat(program)}/files", files={"file": ("big.txt", b"x" * 2048)})
    assert response.status_code == 413 and response.json()["error"]["code"] == "request_too_large"


def test_program_text_is_labelled_in_the_feed(ivan, api):
    program = api("ivan")
    chat_id = chat(program)
    clean(program, chat_id)
    assert "Текст из программы" in ivan.get(f"/chats/{chat_id}").text


# --- восстановление, таблица соответствий, правки (задача 4) ---------------------------------


def test_restore_returns_originals_and_unknown_labels(api, repo):
    program = api()
    chat_id = chat(program)
    clean(program, chat_id)
    response = program.post(f"/api/v1/chats/{chat_id}/restore", json={"text": "Ответ: <EMAIL_1>, а также <PERSON_99>"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert "i.ivanov@contoso.ru" in result["restored"] and result["unknown"] == ["<PERSON_99>"]
    assert (result["counters"]["restored"], result["counters"]["unknown"]) == (1, 1)
    assert [(i.id, i.kind) for i in repo.items(chat_id)][-1] == (result["item_id"], "answer")


def test_restore_limits_are_json_errors(api):
    program = api()
    chat_id = chat(program)
    responses = [
        program.post(f"/api/v1/chats/{chat_id}/restore", json={"text": " "}),
        program.post(f"/api/v1/chats/{chat_id}/restore", json={"text": "я" * 500_001}),
    ]
    assert [(r.status_code, r.json()["error"]["code"]) for r in responses] == [(422, "invalid_input"), (413, "request_too_large")]


def test_entities_list_replacements_originals_and_counts(api):
    program = api()
    chat_id = chat(program)
    clean(program, chat_id, "Пишите i.ivanov@contoso.ru, копия — i.ivanov@contoso.ru")
    entities = program.get(f"/api/v1/chats/{chat_id}/entities").json()
    [email] = [e for e in entities if e["type"] == "EMAIL"]
    assert "<EMAIL_1>" in email["replacements"] and email["original"] == "i.ivanov@contoso.ru" and email["count"] == 2
    assert set(email) == {"id", "type", "replacements", "original", "forms", "count"}


def test_mask_and_unmask_change_the_texts(api):
    program = api()
    chat_id = chat(program)
    item_id = clean(program, chat_id).json()["item_id"]
    rules = f"/api/v1/chats/{chat_id}/rules"
    masked = program.post(rules, json={"action": "mask", "value": "Заря-Восток", "type": "TERM", "item_id": item_id})
    assert masked.json() == {"changed": 1}
    assert "<TERM_1>" in program.get(f"/api/v1/chats/{chat_id}/items/{item_id}").json()["sanitized"]
    assert program.post(rules, json={"action": "unmask", "value": "i.ivanov@contoso.ru"}).json() == {"changed": 1}
    assert "i.ivanov@contoso.ru" in program.get(f"/api/v1/chats/{chat_id}/items/{item_id}").json()["sanitized"]


def test_bad_rules_are_422(api):
    program = api()
    chat_id, other = chat(program), chat(program)
    item_id = clean(program, chat_id).json()["item_id"]
    foreign = clean(program, other).json()["item_id"]
    rules = f"/api/v1/chats/{chat_id}/rules"
    for body in (
        {"action": "mask", "value": "Лето-Сириус", "type": "TERM", "item_id": item_id},
        {"action": "mask", "value": "Заря-Восток", "type": "NOPE", "item_id": item_id},
        {"action": "mask", "value": "Заря-Восток", "type": "TERM"},
        {"action": "mask", "value": " ", "type": "TERM", "item_id": item_id},
        {"action": "unmask", "value": ""},
        {"action": "hide", "value": "Заря-Восток"},
    ):
        response = program.post(rules, json=body)
        assert (response.status_code, response.json()["error"]["code"]) == (422, "invalid_input"), body
        assert "Лето-Сириус" not in response.text
    refused = program.post(rules, json={"action": "mask", "value": "Заря-Восток", "type": "TERM", "item_id": foreign})
    assert refused.status_code == 422 and refused.json()["error"]["message"] == "выделите фрагмент текста"
