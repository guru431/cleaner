"""Explicit original-text consent uses only the configured local transport."""
import json
from concurrent.futures import Executor, Future

import httpx
import pytest

from cleaner.core.types import EntityType, Policy
from cleaner.engines import Engines, GATEWAY_KEY_ENV
from cleaner.storage.repo import Item
from cleaner.web.jobs import Jobs


@pytest.fixture
def local(api, app, repo, tmp_path):
    program = api()
    cid = program.post("/api/v1/chats", json={"layers": {"ner": False}}).json()["id"]
    sent = []

    def receive(request):
        sent.append(request)
        return httpx.Response(200, text='data: {"choices":[{"delta":{"content":"Local <EMAIL_1>"}}]}\n\ndata: [DONE]\n\n')

    app.state.service.engines = Engines(repo, tmp_path, environ={GATEWAY_KEY_ENV: "invented-local-key"},
                                         transport=httpx.MockTransport(receive))
    app.state.service.cloud_send = lambda *a, **kw: pytest.fail("cloud transport was called")
    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    return program, cid, sent


def prepare(local):
    program, cid, _ = local
    return program.post(f"/api/v1/chats/{cid}/local-requests", json={"messages": [{"role": "user", "content": "mail original@contoso.ru"}]})


def test_local_preview_shows_originals_and_needs_no_cloud_provider(local, repo):
    program, cid, sent = local
    shown = prepare(local)
    assert shown.status_code == 200, shown.text
    assert shown.json()["originals"] and shown.json()["destination"]["url"].startswith("http://127.0.0.1")
    assert sent == [] and "original@contoso.ru" in shown.json()["messages"][0]["content"]
    receipt = {"receipt": shown.json()["receipt"]}
    assert program.post(f"/api/v1/chats/{cid}/requests/send", json=receipt).status_code == 409
    result = program.post(f"/api/v1/chats/{cid}/local-requests/send", json=receipt)
    assert result.status_code == 202, result.text
    assert len(sent) == 1 and sent[0].url.host == "127.0.0.1"
    assert json.loads(sent[0].content)["messages"][-1]["content"] == "mail original@contoso.ru"
    item_id = result.json()["item_id"]
    events = program.get(f"/api/v1/chats/{cid}/answers/{item_id}/events")
    assert 'Local <EMAIL_1>' in events.text and repo.item(cid, item_id).source == "local"
    retry = program.post(f"/api/v1/chats/{cid}/local-requests/send", json=receipt)
    assert retry.status_code == 202 and retry.json() == {"item_id": item_id, "status": "done"}
    assert len(sent) == 1
    assert program.post(f"/api/v1/chats/{cid}/answers/{item_id}/stop").status_code == 204


def test_address_with_credentials_is_neither_saved_nor_shown_to_key_owners(local, repo, browser):
    """Логин и пароль в адресе локальной модели: форма отказывает, а уже сохранённый адрес не уходит в destination."""
    admin = browser()
    admin.user("root", role="admin")
    admin.login("root")
    form = {"url": "http://admin:invented-pass@127.0.0.1:30000/v1", "model": "qwen-27b-fast", "csrf": admin.csrf}
    refused = admin.client.post("/settings/local-llm", data=form)
    assert refused.status_code == 400 and "логин и пароль" in refused.text
    repo.set_setting("local_llm.url", form["url"])               # записан до проверки
    shown = prepare(local)
    assert shown.status_code != 200 and "invented-pass" not in shown.text and local[2] == []


class Deferred(Executor):
    """Очередь, которую тест запускает сам: задание можно снять до начала."""

    def __init__(self):
        self.tasks = []

    def submit(self, fn, /, *args, **kwargs):
        future = Future()
        self.tasks.append((future, fn, args))
        return future

    def run(self):
        future, fn, args = self.tasks.pop(0)
        if future.set_running_or_notify_cancel():
            future.set_result(fn(*args))


def test_local_send_taken_off_the_queue_ends_the_wait_and_is_not_logged(local, app, repo):
    """Как у cloud_send: local_answer — когда задание началось; снятый с очереди ответ закрыт для /events."""
    program, cid, sent = local
    executor = Deferred()
    sends = Jobs(executor)
    service = app.state.service
    service.send_submit = sends.submit

    def send():
        result = program.post(f"/api/v1/chats/{cid}/local-requests/send", json={"receipt": prepare(local).json()["receipt"]})
        assert result.status_code == 202, result.text
        item_id = result.json()["item_id"]
        return item_id, service.live.get(item_id), next(iter(sends._tasks.values()))

    item_id, live, task = send()
    assert sends.cancel(task.id, task.user)
    assert live.finished and service.live.get(item_id) is None
    assert repo.item(cid, item_id).status == "failed" and repo.audit_events("local_answer") == [] and sent == []
    executor.run()
    item_id, live, task = send()
    assert repo.audit_events("local_answer") == []
    executor.run()
    assert repo.item(cid, item_id).status == "done" and len(sent) == 1
    assert [e.details for e in repo.audit_events("local_answer")] == [{"messages": 1, "via": "api"}]


def test_local_answer_events_carry_the_whole_prefix(api, app, repo):
    """Контракт SSE — весь префикс, клиент заменяет показанное: ответ из двух частей не показывается последним куском,
    и при обрыве без done на экране весь полученный текст."""
    program = api()
    cid = program.post("/api/v1/chats", json={}).json()["id"]
    item = repo.add_item(cid, Item("local-answer", 0, "answer", "", None, source="local", status="running"))

    class TwoParts:
        """Ответ, у которого к каждому опросу страницы приходит следующая часть."""

        def __init__(self):
            self.parts = iter(["Local ", "Local answer"])
            self.finished = False

        def text(self):
            text = next(self.parts)
            self.finished = text == "Local answer"
            return text

    app.state.service.live.get = lambda item_id: TwoParts()
    repo.finish_answer(cid, item.id, "Local answer", "done", {})
    events = program.get(f"/api/v1/chats/{cid}/answers/{item.id}/events").text
    shown = [json.loads(line[6:])["text"] for line in events.splitlines() if line.startswith("data: ")]
    assert shown == ["Local ", "Local answer", "Local answer"]       # два события text и done


def test_local_recipient_change_and_other_owner_invalidate_consent(local, repo, api):
    program, cid, sent = local
    shown = prepare(local).json()
    other = api("other")
    path = f"/api/v1/chats/{cid}/local-requests/send"
    assert other.post(path, json={}).status_code == 404
    repo.set_setting("local_llm.model", "another-local-model")
    assert program.post(path, json={"receipt": shown["receipt"]}).status_code == 409
    assert sent == []
    repo.set_setting("local_llm.url", "https://public.example/v1")
    assert prepare(local).status_code == 409 and sent == []


@pytest.mark.parametrize("change", ["model", "key"])
def test_queued_local_send_requires_current_consent(local, app, repo, change):
    program, chat, sent = local
    executor = Deferred()
    app.state.service.send_submit = Jobs(executor).submit
    shown = prepare(local).json()
    result = program.post(f"/api/v1/chats/{chat}/local-requests/send", json={"receipt": shown["receipt"]})
    assert result.status_code == 202
    if change == "model":
        repo.set_setting("local_llm.model", "another-local-model")
    else:
        repo.disable_api_key(program.key_id)
    executor.run()
    item = repo.item(chat, result.json()["item_id"])
    assert item.status == "failed" and "проверьте запрос ещё раз" in item.meta["error"]
    assert repo.audit_events("local_answer") == [] and sent == []


@pytest.mark.parametrize("character", ["Я", "😀"])
def test_local_preview_receipt_fits_the_send_route(local, app, character):
    program, chat, sent = local
    app.state.service.max_text_chars = 1_100_000
    text = character * 1_100_000
    prefix = f"/api/v1/chats/{chat}/local-requests"
    shown = program.post(prefix, json={"messages": [{"role": "user", "content": text}]})
    assert shown.status_code == 200 and shown.json()["messages"][0]["content"] == text
    response = program.post(prefix + "/send", json={"receipt": shown.json()["receipt"]})
    assert response.status_code == 202
    assert len(sent) == 1 and json.loads(sent[0].content)["messages"][0]["content"] == text


def test_preview_over_receipt_limit_is_rejected_without_invalidating_previous_preview(local, repo, monkeypatch):
    from cleaner.web import routes_api

    program, chat, _ = local
    valid = prepare(local).json()
    before = repo.chat_version(chat)
    monkeypatch.setattr(routes_api, "_RECEIPT_LIMIT", 128)
    assert prepare(local).status_code == 413 and repo.chat_version(chat) == before
    result = program.post(f"/api/v1/chats/{chat}/local-requests/send", json={"receipt": valid["receipt"]})
    assert result.status_code == 202
