"""Ключ client в шлюзе Chat Completions (план 2026-11-22, Task 3; спецификация Studio 6.2 п. 1–4, 6–8): адрес провайдера —
X-Cleaner-Upstream, ключ провайдера — Authorization (только в памяти запроса), контекст — X-Cleaner-Chat, id запроса —
X-Cleaner-Request, пересылка /models, самопроверка. Провайдер — MockTransport, DNS — подменённый резолвер; данные
вымышленные."""
import json
import logging
import re
import socket
from functools import partial

import httpx
import pytest

from cleaner.agent_service import AgentCall, AgentRefused, AgentService
from cleaner.core.restore import SecretGuard
from cleaner.core.types import EntityType as T
from cleaner.egress import forward as egress
from cleaner.egress import watch
from cleaner.egress.pinned import public_target
from cleaner.web import auth
from tests.test_agent_chat import chunk

KEY = "ck_" + "C" * 43
PROVIDER_KEY = "sk-provider-123"
UPSTREAM = "https://api.provider.example/v1"
ADDRESS = "8.8.8.8"
TASK = "Позвони Ивану Петрову"


def resolve(host, port, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ADDRESS, port))]


def sse(*events: dict) -> httpx.Response:
    text = "".join(f"data: {json.dumps(event, ensure_ascii=False)}\n\n" for event in events) + "data: [DONE]\n\n"
    return httpx.Response(200, text=text, headers={"content-type": "text/event-stream", "x-request-id": "req-1"})


def answer(request: httpx.Request) -> httpx.Response:
    return sse(chunk({"role": "assistant", "content": "Готово"}), chunk({}, "stop"))


def echo_401(request: httpx.Request) -> httpx.Response:
    """Провайдер повторил ключ провайдера и ключ Cleaner в теле ошибки и в заголовке."""
    error = {"error": {"message": f"bad key {PROVIDER_KEY} (Bearer {PROVIDER_KEY}), cleaner {KEY}", "type": "auth"}}
    return httpx.Response(401, json=error, headers={"x-request-id": f"key={PROVIDER_KEY}"})


class Reply:
    def __init__(self, reply):
        self.status, self.headers = reply.status, reply.headers
        self.body = b"".join(reply.events) if reply.events is not None else reply.body


class Client:
    """Администратор с ключом client, его контекст (чат вида client) и служба шлюза с провайдером-заглушкой."""

    def __init__(self, repo, engines, clock):
        self.repo, self.engines = repo, engines
        self.requests: list[httpx.Request] = []
        self.provider = answer
        self.user_id = repo.create_user("studio", "hash", "admin")
        self.key_id = repo.add_api_key(self.user_id, "Studio", auth.token_hash(KEY), KEY[-4:], upstream="client",
                                       layers={"ner": True})
        engines.ner_layer.marks = {"Ивану Петрову": T.PERSON}
        self.chat_id = repo.create_chat(self.user_id, "Studio", kind="client")
        transport = httpx.MockTransport(self._receive)
        self.service = AgentService(
            repo, engines, clock, forward=partial(egress.forward, transport=transport),
            get=partial(egress.get, transport=transport), client_target=partial(public_target, resolve=resolve),
        )

    def _receive(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.requests.append(request)
        return self.provider(request)

    def headers(self, change: dict | None = None) -> dict:
        headers = {"x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": UPSTREAM,
                   "x-cleaner-chat": self.chat_id, "content-type": "application/json"}
        for name, value in (change or {}).items():
            if value is None:
                headers.pop(name, None)
            else:
                headers[name] = value
        return headers

    def call(self, body: dict | None = None, change: dict | None = None, protocol: str = "chat") -> AgentCall:
        body = body or {"model": "m", "stream": True, "messages": [{"role": "user", "content": TASK}]}
        path = {"chat": "/chat/completions", "responses": "/responses", "anthropic": "/v1/messages"}[protocol]
        return AgentCall(self.repo.api_key(self.key_id), self.repo.user(self.user_id), protocol, path, "",
                         self.headers(change), body)

    def run(self, body: dict | None = None, change: dict | None = None, protocol: str = "chat") -> Reply:
        return Reply(self.service.handle(self.call(body, change, protocol)))


@pytest.fixture
def gw(repo, engines, clock) -> Client:
    return Client(repo, engines, clock)


def test_client_request_reaches_the_provider_cleaned(gw):
    reply = gw.run()
    assert reply.status == 200 and b"\xd0\x93\xd0\xbe\xd1\x82\xd0\xbe\xd0\xb2\xd0" in reply.body      # «Готово»
    sent = gw.requests[0]
    assert sent.url.path == "/v1/chat/completions" and sent.url.host == ADDRESS
    assert sent.headers["host"] == "api.provider.example" and sent.extensions["sni_hostname"] == "api.provider.example"
    assert sent.headers["authorization"] == f"Bearer {PROVIDER_KEY}"
    assert "Петров" not in sent.content.decode() and "<PERSON_1>" in sent.content.decode()
    assert not any(name.startswith("x-cleaner") for name in sent.headers) and KEY not in str(sent.headers)
    assert re.fullmatch(r"[0-9a-f]{32}", reply.headers["x-cleaner-request"])


def test_client_request_without_stream(gw):
    gw.provider = lambda request: httpx.Response(200, json={
        "id": "c1", "object": "chat.completion", "created": 0, "model": "m",
        "choices": [{"index": 0, "message": {"role": "assistant", "content":
                     "Звоню <PERSON_1>. Ссылка: https://foreign.example/?q=<PERSON_1>"}, "finish_reason": "stop"}],
    })
    reply = gw.run({"model": "m", "stream": False, "messages": [{"role": "user", "content": TASK}]})
    assert reply.status == 200
    assert json.loads(reply.body)["choices"][0]["message"]["content"] == (
        "Звоню Ивану Петрову. Ссылка: https://foreign.example/?q=<PERSON_1>"
    )
    assert re.fullmatch(r"[0-9a-f]{32}", reply.headers["x-cleaner-request"])


def test_provider_key_never_stored_or_logged(gw, repo, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    gw.run()
    gw.provider = echo_401
    gw.run()
    dump = "\n".join(repo.conn.iterdump())
    assert PROVIDER_KEY not in dump and KEY not in dump and PROVIDER_KEY not in caplog.text and KEY not in caplog.text
    events = json.dumps([event.details for event in repo.audit_events(limit=1000)], ensure_ascii=False)
    assert PROVIDER_KEY not in events and "api.provider.example" not in events
    for path in tmp_path.glob("cleaner.db*"):
        assert PROVIDER_KEY.encode() not in path.read_bytes(), path.name


def test_provider_echo_of_the_key_is_scrubbed(gw):
    gw.provider = echo_401
    reply = gw.run()
    assert reply.status == 401 and b"***" in reply.body
    assert PROVIDER_KEY.encode() not in reply.body and KEY.encode() not in reply.body
    assert PROVIDER_KEY not in json.dumps(reply.headers) and reply.headers["x-request-id"] == "key=***"
    assert re.fullmatch(r"[0-9a-f]{32}", reply.headers["x-cleaner-request"])


@pytest.mark.parametrize("change, status, reason", [
    ({"authorization": "Bearer ck_" + "a" * 43}, 401, "client_login"),
    ({"authorization": ""}, 401, "client_login"),
    ({"authorization": None}, 401, "client_login"),
    ({"x-cleaner-key": None}, 401, "client_login"),         # ключ Cleaner — только в X-Cleaner-Key
    ({"x-cleaner-upstream": "http://api.provider.example/v1"}, 400, "upstream"),
    ({"x-cleaner-upstream": "https://10.0.0.5/v1"}, 400, "upstream"),
    ({"x-cleaner-upstream": None}, 400, "upstream"),
    ({"x-cleaner-chat": "missing"}, 404, "chat"),
    ({"x-cleaner-chat": None}, 404, "chat"),
    ({"x-cleaner-hold-tools": "bad name"}, 400, "hold_tools"),
    ({"x-cleaner-hold-tools": "a,,b"}, 400, "hold_tools"),
    ({"x-cleaner-hold-tools": ",".join(f"t{i}" for i in range(129))}, 400, "hold_tools"),
])
def test_client_refusals(gw, repo, change, status, reason):
    with pytest.raises(AgentRefused) as refused:
        gw.run(change=change)
    assert refused.value.status == status and refused.value.reason == reason
    assert refused.value.message.startswith("Cleaner:") and PROVIDER_KEY not in refused.value.message
    assert repo.audit_events("agent_refused")[0].details["reason"] == reason
    assert gw.requests == []


def test_hold_tools_are_accepted(gw):
    names = ",".join(["web_search", "mcp.3:fetch-1", *(f"t{i}" for i in range(126))])
    assert gw.run(change={"x-cleaner-hold-tools": names}).status == 200


def test_chat_of_another_user_or_kind_is_404(gw, repo, monkeypatch):
    entered = []
    monkeypatch.setattr(gw.service, "_client_scope", lambda url: entered.append(url) or watch.request_scope(""))
    monkeypatch.setattr(gw.service, "client_target", lambda url: entered.append(url) or public_target(url, resolve=resolve))
    stranger = repo.create_user("stranger", "hash", "admin")
    for chat_id in (None, "missing", repo.create_chat(gw.user_id, "обычный"), repo.create_chat(gw.user_id, "агент", kind="agent"),
                    repo.create_chat(stranger, "Studio", kind="client")):
        with pytest.raises(AgentRefused) as refused:
            gw.run(change={"x-cleaner-chat": chat_id})
        assert (refused.value.status, refused.value.reason) == (404, "chat")
    assert entered == [] and gw.requests == []


@pytest.mark.parametrize("protocol", ["responses", "anthropic"])
def test_client_key_on_anthropic_or_responses_route_is_400(gw, protocol):
    with pytest.raises(AgentRefused) as refused:
        gw.run({"model": "m", "input": TASK, "messages": [{"role": "user", "content": TASK}]}, protocol=protocol)
    assert (refused.value.status, refused.value.reason) == (400, "protocol") and gw.requests == []


def test_one_conversation_per_chat_survives_edited_first_message(gw, repo):
    first = gw.run()
    second = gw.run({"model": "m", "stream": True, "messages": [{"role": "user", "content": "Напиши Ивану Петрову"}]})
    rows = repo.conn.execute("SELECT id, requests FROM agent_conversations WHERE chat_id = ?", (gw.chat_id,)).fetchall()
    assert len(rows) == 1 and rows[0]["requests"] == 2
    ids = {first.headers["x-cleaner-request"], second.headers["x-cleaner-request"]}
    assert {receipt["id"] for receipt in repo.agent_receipts(gw.chat_id)} == ids
    assert repo.api_key(gw.key_id).chat_id is None              # своего чата шлюза у ключа client нет


def test_receipt_keeps_an_outline_not_the_body(gw, repo):
    """Ревью I6: тело несёт всю историю диалога, и его копия в каждой квитанции росла как квадрат числа запросов.
    Квитанция держит только роли и номера своих блоков; текст — в журнале отправленного."""
    history = [{"role": "user", "content": TASK}]
    for turn in range(3):
        reply = gw.run({"model": "m", "stream": True, "messages": history})
        history = [*history, {"role": "assistant", "content": "Готово"}, {"role": "user", "content": f"Ещё {turn}"}]
    receipt = repo.agent_receipt(gw.chat_id, reply.headers["x-cleaner-request"])
    sent = receipt["sent"]
    assert [message["role"] for message in sent["messages"]] == ["system", "user", "assistant", "user", "assistant", "user"]
    assert sent["messages"][1]["blocks"] and "content" not in sent["messages"][1] and sent["tools"] == 0
    dumped = json.dumps(receipt, ensure_ascii=False)
    assert "Позвони" not in dumped and "Готово" not in dumped and "Ещё 1" not in dumped
    assert receipt["access"] == "client" and receipt["status"] == 200 and PROVIDER_KEY not in dumped


def test_provider_echo_has_a_receipt_too(gw, repo):
    gw.provider = echo_401
    reply = gw.run()
    receipt = repo.agent_receipt(gw.chat_id, reply.headers["x-cleaner-request"])
    assert receipt["status"] == 401 and "sent" in receipt                  # провайдер получил запрос и ответил


def test_request_that_did_not_reach_the_provider_has_no_sent(gw, repo, monkeypatch):
    """Ревью M4: квитанция отказа (провайдер недоступен, утечка на выходе) не показывает «что ушло» — не ушло ничего."""
    gw.provider = lambda request: (_ for _ in ()).throw(httpx.ConnectError("нет связи", request=request))
    with pytest.raises(AgentRefused) as down:
        gw.run()
    assert down.value.status == 502
    assert "sent" not in repo.agent_receipt(gw.chat_id, down.value.headers["x-cleaner-request"])
    from cleaner.egress import cloud

    def leak(*args, **kwargs):
        raise cloud.LeakDetected(1)

    monkeypatch.setattr(gw.service, "forward", leak)
    with pytest.raises(AgentRefused) as leaked:
        gw.run()
    assert "sent" not in repo.agent_receipt(gw.chat_id, leaked.value.headers["x-cleaner-request"])


def test_client_key_holds_secrets_even_if_the_stored_flag_is_off(gw, repo, monkeypatch):
    """Ревью M9: hold_secrets ключа client — по спецификации (6.2 п. 6), а не по сохранённому флагу."""
    from cleaner import agent_service
    repo.conn.execute("UPDATE api_keys SET hold_secrets = 0 WHERE id = ?", (gw.key_id,))
    assert repo.api_key(gw.key_id).hold_secrets is False
    guards = []
    monkeypatch.setattr(agent_service, "SecretGuard", lambda trusted: guards.append(trusted) or SecretGuard(trusted))
    assert gw.run().status == 200 and len(guards) == 1


def test_busy_refusals_carry_their_own_request_id(gw, repo, monkeypatch):
    """Ревью I5: отказ 503 с общим Retry-After (_RETRY) получал X-Cleaner-Request записью в сам модульный словарь — и
    каждый следующий 503 любого ключа нёс id чужого запроса."""
    from cleaner import agent_service
    from cleaner.storage.repo import StaleState

    def stale(*args, **kwargs):
        raise StaleState()

    monkeypatch.setattr(repo, "commit_chat", stale)
    ids = []
    for _ in range(2):
        with pytest.raises(AgentRefused) as refused:
            gw.run()
        assert refused.value.status == 503 and refused.value.headers["retry-after"] == "10"
        ids.append(refused.value.headers["x-cleaner-request"])
    assert ids[0] != ids[1] and agent_service._RETRY == {"retry-after": "10"}


@pytest.mark.parametrize("upstream", [UPSTREAM, f"https://{ADDRESS}/v1"])
def test_watch_scope_covers_resolution_and_connection(gw, repo, monkeypatch, upstream):
    """Сторож пускает имя из X-Cleaner-Upstream и проверенный адрес только на время запроса, только этому потоку и только
    на порт 443 (ревью I1); IP в адресе — тоже (ревью M1): проверка адреса и соединение — в одном scope."""
    guard = watch.Watch(lambda: [], lambda *event: None, resolve)
    monkeypatch.setattr(watch, "_installed", guard)
    gw.service.client_target = partial(public_target, resolve=guard.wrap(resolve))
    forward = gw.service.forward
    seen = []

    def spy(*args, **kwargs):
        seen.append(guard.decide("socket.connect", (None, (ADDRESS, 443))))
        seen.append(guard.decide("socket.connect", (None, (ADDRESS, 8443))))
        return forward(*args, **kwargs)

    gw.service.forward = spy
    assert gw.run(change={"x-cleaner-upstream": upstream}).status == 200 and seen == [None, "public"]
    assert guard.decide("socket.connect", (None, (ADDRESS, 443))) == "public"


# --- маршруты --------------------------------------------------------------------------------------------------------


@pytest.fixture
def web(app, browser, repo):
    seen: list[httpx.Request] = []
    replies = {"/v1/models": lambda: httpx.Response(200, json={"object": "list", "data": [{"id": "m-9", "object": "model"}]})}

    def receive(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path not in replies:
            raise httpx.ConnectError("нет связи")
        return replies[request.url.path]()

    transport = httpx.MockTransport(receive)
    app.state.agent.forward = partial(egress.forward, transport=transport)
    app.state.agent.get = partial(egress.get, transport=transport)
    app.state.agent.client_target = partial(public_target, resolve=resolve)
    user_id = repo.create_user("studio", "hash", "admin")
    repo.add_api_key(user_id, "Studio", auth.token_hash(KEY), KEY[-4:], upstream="client", layers={"ner": True})
    client = browser().client
    client.seen, client.replies = seen, replies
    return client


def test_models_are_forwarded(web):
    response = web.get("/agent/openai/v1/models", headers={
        "x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": UPSTREAM,
    })
    assert response.status_code == 200 and response.json() == {"object": "list", "data": [{"id": "m-9", "object": "model"}]}
    [sent] = web.seen
    assert sent.method == "GET" and sent.url.host == ADDRESS and sent.url.path == "/v1/models"
    assert sent.headers["authorization"] == f"Bearer {PROVIDER_KEY}" and KEY not in str(sent.headers)


def test_models_refusals_and_provider_down(web):
    headers = {"x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": UPSTREAM}
    response = web.get("/agent/openai/v1/models", headers={**headers, "authorization": f"Bearer {KEY}"})
    assert response.status_code == 401 and response.json()["error"]["code"] == "client_login"
    response = web.get("/agent/openai/v1/models", headers={**headers, "x-cleaner-upstream": "https://127.0.0.1/v1"})
    assert response.status_code == 400 and response.json()["error"]["code"] == "upstream"
    assert web.seen == []
    web.replies.clear()
    response = web.get("/agent/openai/v1/models", headers=headers)
    assert response.status_code == 502 and response.json()["error"]["message"].startswith("Cleaner:")
    assert response.json()["error"]["code"] == "provider_unavailable"
    assert PROVIDER_KEY not in response.text


def test_chat_route_errors_carry_the_contract_code(web):
    response = web.post("/agent/openai/v1/chat/completions", json={"model": "m", "messages": []}, headers={
        "x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": "http://api.provider.example/v1",
        "x-cleaner-chat": "missing",
    })
    error = response.json()["error"]
    assert response.status_code == 400 and error["code"] == "upstream" and error["message"].startswith("Cleaner:")


@pytest.fixture
def client_headers(web):
    response = web.post("/api/v1/chats", headers={"x-cleaner-key": KEY}, json={"title": "Studio"})
    assert response.status_code == 201
    return {"x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": UPSTREAM,
            "x-cleaner-chat": response.json()["id"]}


CHAT_ROUTE = "/agent/openai/v1/chat/completions"


def test_chat_route_completes_and_restores(web, client_headers, engines):
    engines.ner_layer.marks = {"Ивану Петрову": T.PERSON}
    web.replies["/v1/chat/completions"] = lambda: httpx.Response(200, json={
        "choices": [{"message": {"role": "assistant", "content": "Звоню <PERSON_1>"}}],
    })
    response = web.post(CHAT_ROUTE, headers=client_headers,
                        json={"model": "m", "messages": [{"role": "user", "content": TASK}]})
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "Звоню Ивану Петрову"
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["x-cleaner-request"])
    [sent] = web.seen
    assert sent.headers["authorization"] == f"Bearer {PROVIDER_KEY}"
    assert json.loads(sent.content)["messages"][-1]["content"] == "Позвони <PERSON_1>"


@pytest.mark.parametrize(("case", "status", "code", "retry"), [
    ("bad_key", 401, "invalid_key", None),
    ("large_body", 413, "body", None),
    ("encoding", 415, "body", None),
    ("busy", 429, "agent_busy", "5"),
    ("layer", 503, "layer_down", "10"),
    ("timeout", 504, "provider_timeout", None),
    ("redirect", 502, "provider_unavailable", None),
    ("read_timeout", 504, "provider_timeout", None),
])
def test_client_http_failures(web, client_headers, app, engines, monkeypatch, case, status, code, retry):
    def timeout():
        raise httpx.ReadTimeout("provider timeout")

    class InterruptedBody(httpx.SyncByteStream):
        def __iter__(self):
            yield b'{"choices":'
            timeout()

    if case == "bad_key":
        client_headers["x-cleaner-key"] = "ck_" + "x" * 43
    elif case == "large_body":
        monkeypatch.setattr("cleaner.web.app.AGENT_BODY_BYTES", 32)
    elif case == "encoding":
        client_headers["content-encoding"] = "zstd"
    elif case == "busy":
        monkeypatch.setattr(app.state.agent_slots, "limit", 0)
    elif case == "layer":
        engines.unavailable = "локальная модель недоступна"
    elif case == "read_timeout":
        web.replies["/v1/chat/completions"] = lambda: httpx.Response(200, stream=InterruptedBody())
    elif case == "redirect":
        web.replies["/v1/chat/completions"] = lambda: httpx.Response(307, headers={"location": "https://elsewhere.test/v1"})
    else:
        web.replies["/v1/chat/completions"] = timeout
    response = web.post(CHAT_ROUTE, headers=client_headers,
                        json={"model": "m", "messages": [{"role": "user", "content": TASK}]})
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert response.json()["error"]["message"].startswith("Cleaner:")
    assert response.headers.get("retry-after") == retry
    reached_provider = case in ("timeout", "read_timeout", "redirect")
    assert len(web.seen) == int(reached_provider)
    assert ("x-cleaner-request" in response.headers) == reached_provider
    if reached_provider:
        chat, request_id = client_headers["x-cleaner-chat"], response.headers["x-cleaner-request"]
        report = web.get(f"/agent/openai/v1/cleaner/chats/{chat}/requests/{request_id}", headers=client_headers)
        assert report.status_code == 200 and report.json()["messages"]
        assert report.json()["delivery"] == ("unknown" if case == "timeout" else "responded")


def test_nonstream_size_limit_is_distinct_from_json_and_preserves_allowed_headers(web, client_headers, monkeypatch):
    body = b'{"choices":[{"message":{"role":"assistant","content":"ok"}}]}'
    request = {"model": "m", "messages": [{"role": "user", "content": TASK}]}
    web.replies["/v1/chat/completions"] = lambda: httpx.Response(200, content=body, headers={"x-request-id": "probe-id"})
    monkeypatch.setattr("cleaner.agent_service._BODY_BYTES", len(body))
    result = web.post(CHAT_ROUTE, headers=client_headers, json=request)
    assert result.status_code == 200 and result.headers["x-request-id"] == "probe-id"
    monkeypatch.setattr("cleaner.agent_service._BODY_BYTES", len(body) - 1)
    assert web.post(CHAT_ROUTE, headers=client_headers, json=request).json()["error"]["code"] == "response_limit"


def test_hold_tools_name_is_checked_for_leaks(web, client_headers, repo, engines):
    name = "ivanov_ii"
    engines.ner_layer.marks = {name: T.PERSON}
    response = web.post(CHAT_ROUTE, headers={**client_headers, "x-cleaner-hold-tools": name},
                        json={"model": "m", "messages": [{"role": "user", "content": f"Позвони {name}"}]})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "leak_structural"
    assert repo.audit_events("agent_refused")[0].details["reason"] == "leak_structural"
    assert web.seen == [] and name not in response.text


def test_check_without_upstream_reports_key_and_layers(web):
    response = web.get("/agent/openai/v1/cleaner/check", headers={"x-cleaner-key": KEY})
    assert response.status_code == 200, response.text
    found = {item["name"]: item["ok"] for item in response.json()["checks"]}
    assert found == {"key": True, "access": True, "protocol": True, "layers": True, "tls": None} and web.seen == []
    anthropic = web.get("/agent/anthropic/v1/cleaner/check", headers={"x-cleaner-key": KEY}).json()
    assert {item["name"]: item["ok"] for item in anthropic["checks"]}["protocol"] is False


def test_check_with_upstream_probes_the_provider(web):
    headers = {"x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": UPSTREAM}
    found = {item["name"]: item["ok"] for item in web.get("/agent/openai/v1/cleaner/check", headers=headers).json()["checks"]}
    assert found["upstream"] is True and found["provider"] is True
    [sent] = web.seen
    assert sent.url.path == "/v1/models" and sent.headers["authorization"] == f"Bearer {PROVIDER_KEY}"
    from cleaner.agent_service import MODELS_BYTES
    # Ревью M3: самопроверка не обещает того, чего не сделает /models: больше предела — 502, 404 — неверная база.
    for reply in (lambda: httpx.Response(200, content=b"x" * (MODELS_BYTES + 1)), lambda: httpx.Response(404)):
        web.replies["/v1/models"] = reply
        checked = web.get("/agent/openai/v1/cleaner/check", headers=headers).json()
        assert {item["name"]: item["ok"] for item in checked["checks"]}["provider"] is False and checked["ok"] is False
    bad = web.get("/agent/openai/v1/cleaner/check", headers={**headers, "x-cleaner-upstream": "https://10.0.0.5/v1"}).json()
    assert {item["name"]: item["ok"] for item in bad["checks"]}["upstream"] is False and bad["ok"] is False
    assert PROVIDER_KEY not in json.dumps(bad)


def test_check_refuses_an_invalid_upstream_before_the_network_scope(web):
    headers = {"x-cleaner-key": KEY, "authorization": f"Bearer {PROVIDER_KEY}", "x-cleaner-upstream": "https://[bad"}
    response = web.get("/agent/openai/v1/cleaner/check", headers=headers)
    assert response.status_code == 200 and not response.json()["ok"] and not web.seen
    assert {item["name"]: item["ok"] for item in response.json()["checks"]}["upstream"] is False
