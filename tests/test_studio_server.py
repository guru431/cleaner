"""The contract server of tests/studio_server.py with --client, as Studio's contract test uses it: a real process, the
client key from its stdout, the provider stub inside. Synthetic data, loopback only."""
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

pytestmark = [pytest.mark.integration, pytest.mark.timeout(60)]

SCRIPT = Path(__file__).with_name("studio_server.py")
EMAIL = "ivan@contoso.ru"
TOOLS = [{"type": "function", "function": {"name": "lookup", "parameters": {
    "type": "object", "properties": {"query": {"type": "string"}}}}}]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    root = tmp_path_factory.mktemp("studio-server")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    log = (root / "server.log").open("wb")
    process = subprocess.Popen([sys.executable, str(SCRIPT), str(root), str(port), "--client"],
                               stdout=subprocess.PIPE, stderr=log, text=True)
    lines = dict(process.stdout.readline().strip().split("=", 1) for _ in range(2))
    url = f"http://127.0.0.1:{port}"
    real = httpx.Client(base_url=url, trust_env=False, timeout=20)
    try:
        for _ in range(400):
            if process.poll() is not None:
                raise AssertionError((root / "server.log").read_text(encoding="utf-8"))
            try:
                if real.get("/login").status_code == 200:
                    break
            except httpx.ConnectError:
                time.sleep(0.05)
        else:
            raise AssertionError("the contract server did not start")
        yield real, lines
    finally:
        real.close()
        process.terminate()
        process.wait(timeout=10)
        process.stdout.close()
        log.close()


def turn(real, lines, chat, messages, *, hold="", upstream=None, stream=True):
    headers = {"X-Cleaner-Key": lines["CLIENT_KEY"], "Authorization": "Bearer sk-fixture", "X-Cleaner-Chat": chat,
               "X-Cleaner-Upstream": upstream or lines["CLIENT_UPSTREAM"]}
    if hold:
        headers["X-Cleaner-Hold-Tools"] = hold
    body = {"model": "stub-model", "stream": stream, "messages": messages, "tools": TOOLS}
    return real.post("/agent/openai/v1/chat/completions", headers=headers, json=body)


def events(response):
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]


def call_arguments(response):
    return "".join(call["function"].get("arguments") or "" for event in events(response)
                   for call in event["choices"][0]["delta"].get("tool_calls", []))


def text(response):
    return "".join(event["choices"][0]["delta"].get("content") or "" for event in events(response))


def test_client_key_runs_a_tool_turn_through_the_stub(server):
    real, lines = server
    keyed = {"X-Cleaner-Key": lines["CLIENT_KEY"]}
    created = real.post("/api/v1/chats", headers=keyed, json={"title": "Studio"})
    assert created.status_code == 201
    chat = created.json()["id"]
    ask = [{"role": "user", "content": f"Найди письма {EMAIL}"}]

    first = turn(real, lines, chat, ask)
    assert first.status_code == 200, first.text
    assert json.loads(call_arguments(first)) == {"query": f"Найди письма {EMAIL}"}      # the tool gets the original
    request = first.headers["x-cleaner-request"]
    assistant = {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": call_arguments(first)}}]}
    result = {"role": "tool", "tool_call_id": "call_1", "content": f"Нашёл письмо от {EMAIL}"}

    second = turn(real, lines, chat, [*ask, assistant, result])
    assert second.status_code == 200, second.text
    assert text(second) == f"Инструмент вернул: Нашёл письмо от {EMAIL}"                 # restored for the browser
    sent = real.get(f"/agent/openai/v1/cleaner/chats/{chat}/requests/{second.headers['x-cleaner-request']}", headers=keyed)
    assert sent.status_code == 200 and EMAIL not in sent.text and sent.json()["tools"] == 1
    assert set(sent.json()["counts"]) == {"EMAIL"}
    assert request != second.headers["x-cleaner-request"]
    assert real.delete(f"/api/v1/chats/{chat}", headers=keyed).status_code == 204


def test_held_tool_arguments_keep_the_replacements(server):
    real, lines = server
    keyed = {"X-Cleaner-Key": lines["CLIENT_KEY"]}
    chat = real.post("/api/v1/chats", headers=keyed, json={"title": "Studio"}).json()["id"]
    reply = turn(real, lines, chat, [{"role": "user", "content": f"Найди письма {EMAIL}"}], hold="lookup")
    assert reply.status_code == 200 and EMAIL not in reply.text and "EMAIL" in call_arguments(reply)


def test_models_and_the_public_address_rule_hold(server):
    real, lines = server
    keyed = {"X-Cleaner-Key": lines["CLIENT_KEY"], "Authorization": "Bearer sk-fixture",
             "X-Cleaner-Upstream": lines["CLIENT_UPSTREAM"]}
    models = real.get("/agent/openai/v1/models", headers=keyed)
    assert models.status_code == 200 and models.json()["data"][0]["id"] == "stub-model"
    chat = real.post("/api/v1/chats", headers=keyed, json={"title": "Studio"}).json()["id"]
    ask = [{"role": "user", "content": "Привет"}]
    for refused in ("https://127.0.0.1/v1", "https://10.0.0.5/v1", "https://other.example/v1", "http://provider.example/v1",
                    "https://user:pass@provider.example/v1"):
        reply = turn(real, lines, chat, ask, upstream=refused)
        assert reply.status_code == 400 and reply.json()["error"]["code"] == "upstream", refused
