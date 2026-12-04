"""Одинаковые вымышленные значения для проверки путей выдачи."""
import json

import pytest

from cleaner.core.types import EntityType, Policy
from cleaner.storage.repo import Item
from tests.test_agent_chat import chunk
from tests.test_agent_client import Client, sse
from tests.test_integration_api import integration, preview, send  # noqa: F401 — фикстура
from tests.test_manual_api import create
from tests.test_web_send import chat_with_question, provider  # noqa: F401 — фикстура


ORIGINAL = "synthetic-fixture@contoso.ru"
QUESTION = f"Почта {ORIGINAL}"
LABEL = "<EMAIL_1>"
PARTS = (f"[x]:\n  <https://external.example/a {LABEL} ", f">\nПочта {LABEL} ")
ANSWER = "".join(PARTS)


def gateway_request():
    return {"model": "m", "stream": True, "messages": [{"role": "user", "content": QUESTION}]}


@pytest.mark.parametrize("route", ["web", "studio", "manual", "client"])
def test_blocked_type_cannot_be_delivered(route, request, repo, ivan, api, engines, clock):
    repo.set_policy(EntityType.EMAIL, Policy.BLOCK)
    if route == "web":
        cid = chat_with_question(ivan, request.getfixturevalue("provider"))
        url = f"/chats/{cid}/send"
        assert ivan.post(url, digest="old-preview").status_code == 400
        assert repo.audit_events("cloud_send") == []
    elif route == "studio":
        studio = request.getfixturevalue("integration")
        shown = preview(studio, QUESTION).json()
        assert not shown["deliverable"] and shown["messages"] == []
        assert send(studio, shown["receipt"]).status_code == 409 and studio[2] == []
    elif route == "manual":
        program = api()
        url, _ = create(program)
        assert program.post(url + "/texts", {"text": QUESTION, "previous": None}).status_code == 202
        shown = program.get(url).json()
        assert "sanitized" not in shown["items"][0] and "text" not in shown["preview"]
    else:
        gateway = Client(repo, engines, clock)
        assert gateway.run(gateway_request()).status == 200
        [sent] = gateway.requests
        text = json.loads(sent.content)["messages"][-1]["content"]
        assert "EMAIL" in text and LABEL not in text and QUESTION not in text


@pytest.mark.parametrize("route", ["web", "studio", "manual", "client"])
def test_foreign_links_keep_replacements_in_every_delivery(route, repo, app, ivan, api, engines, clock, monkeypatch):
    if route == "manual":
        program = api()
        url, _ = create(program)
        program.post(url + "/texts", {"text": QUESTION, "previous": None})
        shown = program.get(url).json()["preview"]
        transfer = program.post(url + "/copy", {"digest": shown["digest"]}).json()["transfer"]
        text = program.post(url + "/restore", {"transfer": transfer, "text": ANSWER}).json()["text"]
        assert text.strip() == ANSWER.replace(f"Почта {LABEL}", QUESTION).strip()
        return
    if route == "client":
        gateway = Client(repo, engines, clock)
        gateway.provider = lambda _: sse(*(chunk({"content": part}) for part in PARTS), chunk({}, "stop"))
        reply = gateway.run(gateway_request())
        text = "".join((json.loads(line[6:])["choices"][0]["delta"].get("content") or "")
                       for line in reply.body.decode().splitlines() if line.startswith("data: {"))
        assert text == ANSWER.replace(f"Почта {LABEL}", QUESTION)
        return
    if route == "web":
        cid = ivan.chat()
        ivan.post(f"/chats/{cid}/input", text=QUESTION)
        get = ivan.get
        path = f"/chats/{cid}/items/answer/stream"
        monkeypatch.setattr("cleaner.web.routes_send._TICK", 0)
    else:
        program = api()
        cid = program.post("/api/v1/chats", {}).json()["id"]
        program.post(f"/api/v1/chats/{cid}/texts", {"text": QUESTION})
        get = program.get
        path = f"/api/v1/chats/{cid}/answers/answer/events"
    repo.add_item(cid, Item("answer", 0, "answer", ANSWER, None, source="api", status="done"))

    class Live:
        reads = 0

        def text(self):
            self.reads += 1
            return "".join(PARTS[:self.reads])

        @property
        def finished(self):
            return self.reads == len(PARTS)

    live = Live()
    monkeypatch.setattr(app.state.service.live, "get", lambda _: live)
    response = get(path)
    assert response.status_code == 200
    texts = [data["text"] for line in response.text.splitlines() if line.startswith("data: ")
             if "text" in (data := json.loads(line[6:]))]
    assert len(texts) >= 2 and ORIGINAL not in texts[0] and texts[-1].endswith(QUESTION + " ")
    assert all(f"https://external.example/a {ORIGINAL}" not in text for text in texts)
