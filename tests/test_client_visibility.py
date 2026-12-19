"""Видимость контекстов Studio (план 2026-11-22, Task 5; спецификация Studio 6.2 п. 11): интерфейс Cleaner по чату ключа
client показывает только даты, числа и удаление — ни текста, ни таблицы замен, ни журнала, ни экрана проверки, для
любого входа. «Что ушло модели» — маршрут шлюза по ключу client, id чата и id запроса. Данные вымышленные."""
import json
import re
from datetime import timedelta
from functools import partial

import httpx
import pytest
from fastapi.routing import iter_route_contexts

from cleaner.agent_service import CLIENT, LEDGER_DAYS, AgentCall, AgentService
from cleaner.core.types import EntityType as T
from cleaner.egress import forward as egress
from cleaner.egress.pinned import public_target
from cleaner.web import auth
from tests.test_agent_client import PROVIDER_KEY, UPSTREAM, resolve

NAME = "Ивану"
SYSTEM = "Ты помощник по звонкам"
TOOL = {"type": "function", "function": {"name": "call", "description": "Позвонить", "parameters": {"type": "object"}}}


def completion(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={
        "id": "c1", "object": "chat.completion", "created": 0, "model": "m",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Звоню <PERSON_1>"}, "finish_reason": "stop"}],
    })


class Studio:
    """Служебная учётка Studio (администратор, ключ client — выпускает только администратор), её контекст с одним
    запросом через шлюз и текстом, добавленным в обход интерфейса: маршрутам есть что показать, и они не должны."""

    def __init__(self, browser, repo, engines, clock, app):
        self.repo, self.clock, self.browser = repo, clock, browser
        self.web = browser()
        self.user_id = self.web.user("studio", "admin")
        self.web.login("studio")
        self.key = auth.new_api_key()
        self.key_id = repo.add_api_key(self.user_id, "Studio", auth.token_hash(self.key), self.key[-4:], upstream=CLIENT,
                                       layers={"ner": True})
        engines.ner_layer.marks = {NAME: T.PERSON, "Петров": T.PERSON}
        self.id = repo.create_chat(self.user_id, "Studio", kind=CLIENT)
        self.sent_to_provider = []

        def forward(request):
            self.sent_to_provider.append(json.loads(request.content))
            return completion(request)

        transport = httpx.MockTransport(forward)
        self.gateway = AgentService(
            repo, engines, clock, forward=partial(egress.forward, transport=transport),
            get=partial(egress.get, transport=transport), client_target=partial(public_target, resolve=resolve),
        )
        self.request = self.send([{"role": "system", "content": SYSTEM},
                                  {"role": "user", "content": [{"type": "text", "text": "Позвони "},
                                                               {"type": "text", "text": NAME}]}])
        self.item = app.state.service.add_input(self.id, self.user_id, "Петров звонил", "paste").id
        self.entity = next(iter(repo.load_state(self.id)[0].entities))

    def send(self, messages: list[dict]) -> str:
        headers = {"x-cleaner-key": self.key, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": UPSTREAM,
                   "x-cleaner-chat": self.id, "content-type": "application/json"}
        body = {"model": "m", "stream": False, "messages": messages, "tools": [TOOL]}
        reply = self.gateway.handle(AgentCall(self.repo.api_key(self.key_id), self.repo.user(self.user_id), "chat",
                                              "/chat/completions", "", headers, body))
        assert reply.status == 200
        return reply.headers["x-cleaner-request"]

    def sent(self, chat_id: str | None = None, request_id: str | None = None, key: str | None = None):
        path = f"/agent/openai/v1/cleaner/chats/{chat_id or self.id}/requests/{request_id or self.request}"
        return self.browser().client.get(path, headers={"X-Cleaner-Key": key or self.key})


@pytest.fixture
def studio(browser, repo, engines, clock, app) -> Studio:
    return Studio(browser, repo, engines, clock, app)


def _chat_routes(app) -> list[tuple[str, str]]:
    """Все маршруты веб-интерфейса одного чата — и будущие: новый маршрут без запрета провалит тест."""
    return sorted({(method, route.path) for route in iter_route_contexts(app.routes)
                   if (route.path or "").startswith("/chats/{chat_id}") for method in route.methods or () if method != "HEAD"})


def _fill(path: str, studio: Studio) -> str:
    return path.format(chat_id=studio.id, item_id=studio.item, entity_id=studio.entity)


ALLOWED = {("GET", "/chats/{chat_id}"), ("POST", "/chats/{chat_id}/delete")}


def _shows_nothing(response) -> None:
    for secret in (NAME, "Иван", "Петров", "<PERSON_1>", SYSTEM, "PERSON_"):
        assert secret not in response.text, secret


def test_every_chat_route_refuses_a_client_context(studio, app):
    """Владелец ключа — администратор: ни одна страница, ни JSON, ни скачивание, ни правка не открывают контекст."""
    routes = _chat_routes(app)
    assert ("GET", "/chats/{chat_id}/entities") in routes and ("GET", "/chats/{chat_id}/items/{item_id}/download") in routes
    for method, path in routes:
        if (method, path) in ALLOWED:
            continue
        url = _fill(path, studio)
        response = studio.web.get(url) if method == "GET" else studio.web.post(
            url, value=NAME, item_id=studio.item, type="PERSON", list="always", confirm="yes", surrogate="<PERSON_1>",
            keep=studio.entity, text=NAME, answer=NAME, digest="0", provider="", layer="ner", enabled="yes",
        )
        assert response.status_code == 404, (method, path, response.status_code)
        _shows_nothing(response)
    assert [item.id for item in studio.repo.items(studio.id)] == [studio.item]        # правки не прошли
    assert studio.repo.chat(studio.id).title == "Studio"


def test_client_context_page_shows_only_dates_and_numbers(studio):
    studio.send([{"role": "user", "content": f"Ещё раз позвони {NAME}"}])
    page = studio.web.get(f"/chats/{studio.id}")
    assert page.status_code == 200
    _shows_nothing(page)
    assert "Запросов: 2" in page.text and "Человек: 2" in page.text
    for hidden in ("/entities", "?request=", "?open=1", "/items/", "Квитанции", "Журнал отправленного"):
        assert hidden not in page.text, hidden
    assert f'action="/chats/{studio.id}/delete"' in page.text
    for query in ({"open": "1"}, {"request": studio.request}, {"request": studio.request, "open": "1"}):
        response = studio.web.get(f"/chats/{studio.id}", **query)
        assert response.status_code == 404, query
        _shows_nothing(response)


def test_other_admin_sees_nothing_of_a_client_context(studio, boss, app):
    for method, path in _chat_routes(app):
        url = _fill(path, studio)
        response = boss.get(url) if method == "GET" else boss.post(url, confirm="yes")
        assert response.status_code == 404, (method, path)
    assert studio.repo.chat(studio.id) is not None


def test_client_contexts_are_one_counted_line(studio, repo):
    for _ in range(2):
        repo.create_chat(studio.user_id, "Studio", kind=CLIENT)
    plain = studio.web.chat("Отчёт")
    for path in ("/chats", "/chats?kind=all", "/chats?kind=chat", "/chats?kind=agent", f"/chats/{plain}",
                 f"/chats/{studio.id}"):
        page = studio.web.client.get(path).text
        assert "Контексты Studio: 3" in page, path
        assert not re.search(r'href="/chats/(?!%s)[0-9a-f]{32}' % plain, page), path       # только обычный чат


def test_no_studio_line_without_contexts(boss):
    assert "Контексты Studio" not in boss.get("/chats").text


def test_owner_can_delete_a_client_context(studio):
    assert studio.web.post(f"/chats/{studio.id}/delete").status_code == 400                 # без подтверждения
    response = studio.web.post(f"/chats/{studio.id}/delete", confirm="yes")
    assert response.status_code == 303 and response.headers["location"] == "/chats"
    assert studio.repo.chat(studio.id) is None


def test_sent_returns_the_cleaned_request(studio):
    response = studio.sent()
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["messages"][0] == {"role": "system", "content": SYSTEM}
    assert body["messages"][-1] == {"role": "user", "content": "Позвони <PERSON_1>"}          # части — склейкой
    assert any("<PERSON_1>" in m["content"] for m in body["messages"][1:-1] if m["role"] == "system")  # правило Cleaner
    assert body["tools"] == 1 and body["counts"] == {"PERSON": 1}
    assert NAME not in response.text


@pytest.mark.parametrize("field, number", [("blocks", -1), ("calls", 999), ("reasoning", False)])
def test_invalid_receipt_reference_does_not_return_another_block(studio, monkeypatch, field, number):
    receipt = studio.repo.agent_receipt(studio.id, studio.request)
    receipt["sent"]["messages"][-1][field] = number if field == "reasoning" else [number]
    monkeypatch.setattr(studio.repo, "agent_receipt", lambda *_: receipt)
    response = studio.sent()
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "journal_unavailable"
    assert SYSTEM not in response.text


def test_sent_counts_only_this_request(studio):
    second = studio.send([{"role": "user", "content": f"Позвони {NAME}, потом Петров"}])
    body = studio.sent(request_id=second).json()
    assert body["messages"][-1] == {"role": "user", "content": "Позвони <PERSON_1>, потом <PERSON_2>"}
    assert body["counts"] == {"PERSON": 2}


def test_sent_rebuilds_history_from_the_ledger(studio):
    """Ревью I6: сообщения собираются из квитанции (роли и номера блоков) и журнала отправленного — и результат
    инструмента, и ответ модели из истории; копии тела в квитанции нет."""
    request = studio.send([
        {"role": "user", "content": f"Позвони {NAME}"},
        {"role": "assistant", "content": "Набираю", "reasoning_content": f"Найду номер {NAME}", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "call", "arguments": json.dumps({"who": NAME})}},
            {"id": "c2", "type": "function", "function": {"name": "check", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "call", "content": f"{NAME} не ответил"},
    ])
    body = studio.sent(request_id=request).json()
    assert [m["role"] for m in body["messages"]] == ["system", "user", "assistant", "tool"]
    assert body["messages"][1:] == studio.sent_to_provider[-1]["messages"][1:]
    assert body["messages"][2]["reasoning_content"] == "Найду номер <PERSON_1>"
    assert [call["id"] for call in body["messages"][2]["tool_calls"]] == ["c1", "c2"]
    assert NAME not in json.dumps(body, ensure_ascii=False)
    receipt = studio.repo.agent_receipt(studio.id, request)
    assert not any(text in json.dumps(receipt, ensure_ascii=False) for text in ("ответил", "arguments", "Найду номер"))


def test_sent_after_journal_prune_is_journal_gone(studio, clock):
    clock.advance(days=LEDGER_DAYS + 1)
    studio.repo.prune_agent((clock.now() - timedelta(days=LEDGER_DAYS)).isoformat(timespec="seconds"))
    assert studio.repo.chat(studio.id) is not None                  # контекст остаётся, журнал — нет
    for response in (studio.sent(), studio.sent(request_id="0" * 32)):
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "journal_gone"
        assert response.json()["error"]["message"].startswith("Cleaner:")

    second = studio.send([{"role": "user", "content": f"Позвони {NAME}"}])
    assert studio.sent(request_id=second).json()["messages"][-1] == {"role": "user", "content": "Позвони <PERSON_1>"}
    assert studio.sent().status_code == 404


def test_delete_client_context_cascades_to_journal_and_receipts(studio):
    [conversation] = studio.repo.chat_conversations(studio.id)

    def counts():
        return [studio.repo.conn.execute(f"SELECT count(*) FROM {table} WHERE conversation = ?",
                                         (conversation.id,)).fetchone()[0]
                for table in ("agent_ledger", "agent_receipts")]

    assert all(counts())
    response = studio.web.client.delete(f"/api/v1/chats/{studio.id}", headers={"X-Cleaner-Key": studio.key})
    assert response.status_code == 204
    assert studio.repo.chat(studio.id) is None and studio.repo.chat_conversations(studio.id) == []
    assert counts() == [0, 0]
    assert studio.sent().json()["error"]["code"] == "chat"


def test_sent_needs_the_client_key_of_the_owner(studio, repo, api):
    stranger = repo.create_user("stranger", "hash", "admin")
    other = auth.new_api_key()
    repo.add_api_key(stranger, "Studio", auth.token_hash(other), other[-4:], upstream=CLIENT)
    plain = api("studio", "admin")                                  # тот же владелец, ключ не client
    foreign = repo.create_chat(stranger, "Studio", kind=CLIENT)
    ordinary = repo.create_chat(studio.user_id, "Отчёт")
    for response in (studio.sent(key=other), studio.sent(key=plain.key), studio.sent(chat_id=foreign),
                     studio.sent(chat_id=ordinary), studio.sent(chat_id="missing")):
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "chat"
        assert NAME not in response.text and "PERSON" not in response.text
    assert studio.sent(key="ck_" + "x" * 43).status_code == 401
    assert json.loads(studio.sent().text)["tools"] == 1


def test_idle_conversation_cannot_be_revived_between_hourly_sweeps(studio, clock):
    clock.advance(days=29, hours=23, minutes=30)
    studio.gateway._prune()
    clock.advance(minutes=31)
    assert studio.sent().status_code == 404
    request = studio.send([{"role": "user", "content": "Позвони "}])
    receipt = studio.repo.agent_receipt(studio.id, request)
    assert receipt["repeated"] == 0 and receipt["new"] > 0
    assert len(studio.repo.agent_receipts(studio.id)) == 1
