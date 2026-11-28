"""Loopback-only Cleaner for Studio's cross-repository contract test; all data is synthetic.

    python tests/studio_server.py <data dir> <port> [<cert.pem> <key.pem>] [--client]

Without --client the server serves the older Studio key (a Cleaner connection to a provider that answers in-process).
With --client it also issues a `client` key (the provider address and key come from the request) and answers for the
provider itself: a stub reached at UPSTREAM. Line `CLIENT_KEY=ck_...` and line `CLIENT_UPSTREAM=https://...` are
printed to stdout once the key exists.

The stub is the only place where the public-address rule is bent, and only here, not in the service: client_target runs
the real pinned.public_target (https only, no login in the address, every address of the name must be public), but its
resolver knows one name, STUB_HOST, and answers a public example address; the checked target is then pointed at
127.0.0.1, and the provider side is an in-process transport (no socket, no TLS). Any other name does not resolve, a
literal private or loopback address is refused as in production. The egress watch is not installed here."""
import argparse
import json
import socket
import sys
from dataclasses import replace
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import uvicorn
import httpx

from cleaner.clock import SystemClock
from cleaner.egress import forward as egress
from cleaner.egress.pinned import Target, public_target
from cleaner.egress.studio_oidc import StudioOIDC
from cleaner.storage import crypto, db
from cleaner.storage.repo import Provider, Repository
from cleaner.web import auth
from cleaner.web.app import create_app
from cleaner.engines import Engines, GATEWAY_KEY_ENV

KEY = "ck_" + "A" * 43
MANUAL_KEY = "ck_" + "M" * 43
STUDIO_TEST_SECRET = "s" * 43
CLIENT_KEY = "ck_" + "C" * 43
CANARY = "ivan@contoso.ru"
STUB_HOST = "provider.example"
UPSTREAM = f"https://{STUB_HOST}/v1"
PUBLIC_EXAMPLE = "8.8.8.8"          # what the check sees for STUB_HOST; the connection goes to 127.0.0.1
MODELS = ("stub-model",)


def resolve(host, port, **kwargs):
    """Only the stub's name resolves, to a public example address: the real check then passes it as in production."""
    if host != STUB_HOST:
        raise socket.gaierror("name not known to the fixture")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_EXAMPLE, port))]


def client_target(url: str) -> Target:
    return replace(public_target(url, resolve=resolve), address="127.0.0.1")


def _text(content) -> str:
    if isinstance(content, list):
        return "".join(part.get("text", "") for part in content if isinstance(part, dict))
    return content or ""


def _call(tools: list, last: str) -> dict:
    """A tool call: the tool whose name is in the last user text (else the first), the text as its first string argument."""
    names = [tool["function"]["name"] for tool in tools]
    name = next((name for name in names if name in last), names[0])
    schema = next(tool["function"].get("parameters") or {} for tool in tools if tool["function"]["name"] == name)
    properties = schema.get("properties") or {}
    field = next((key for key, value in properties.items() if value.get("type") == "string"), None)
    return {"name": name, "arguments": json.dumps({field: last} if field else {}, ensure_ascii=False)}


def _chunk(delta: dict, finish: str | None = None) -> str:
    event = {"id": "stub-1", "object": "chat.completion.chunk", "created": 0, "model": MODELS[0],
             "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return "data: " + json.dumps(event, ensure_ascii=False) + "\n\n"


def _completion(body: dict) -> httpx.Response:
    """The provider: with tools and nothing from a tool yet it calls a tool, with a tool result it repeats the result,
    otherwise it repeats the last user text. Everything it sees is what Cleaner sent: a stub answer shows the cleaning."""
    messages, tools = body.get("messages") or [], body.get("tools") or []
    last = next((_text(m.get("content")) for m in reversed(messages) if m.get("role") == "user"), "")
    done = bool(messages) and messages[-1].get("role") == "tool"
    if tools and not any(m.get("role") == "tool" for m in messages):
        call, text = _call(tools, last), ""
    elif done:
        call, text = None, "Инструмент вернул: " + _text(messages[-1].get("content"))
    else:
        call, text = None, "Модель получила: " + last
    if body.get("stream"):
        parts = [_chunk({"role": "assistant", "content": ""})]
        if call:
            parts.append(_chunk({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                                 "function": {"name": call["name"], "arguments": ""}}]}))
            middle = len(call["arguments"]) // 2
            for piece in (call["arguments"][:middle], call["arguments"][middle:]):
                parts.append(_chunk({"tool_calls": [{"index": 0, "function": {"arguments": piece}}]}))
        else:
            parts.extend(_chunk({"content": text[start:start + 6]}) for start in range(0, len(text), 6))
        parts.append(_chunk({}, "tool_calls" if call else "stop"))
        parts.append("data: [DONE]\n\n")
        return httpx.Response(200, text="".join(parts), headers={"content-type": "text/event-stream"})
    message = {"role": "assistant", "content": text or None}
    if call:
        message["tool_calls"] = [{"id": "call_1", "type": "function", "function": call}]
    return httpx.Response(200, json={
        "id": "stub-1", "object": "chat.completion", "created": 0, "model": MODELS[0],
        "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if call else "stop"}]})


def provider(request: httpx.Request) -> httpx.Response:
    """What a real provider would see: the pinned address, the name in Host and SNI, the user's key and nothing of Cleaner's."""
    def refuse(code: int, message: str) -> httpx.Response:
        return httpx.Response(code, json={"error": {"message": message, "type": "fixture"}})

    request.read()
    login = request.headers.get("authorization", "")
    if request.url.host != "127.0.0.1" or request.headers.get("host") != STUB_HOST \
            or request.extensions.get("sni_hostname") != STUB_HOST:
        return refuse(500, "the request did not go to the checked address")
    if not login.startswith("Bearer ") or login.startswith("Bearer ck_"):
        return refuse(401, "no provider key")
    if any(name.startswith("x-cleaner") for name in request.headers):
        return refuse(500, "a Cleaner header reached the provider")
    if CANARY in request.content.decode("utf-8", "replace"):
        return refuse(500, "uncleaned request reached the provider boundary")
    if request.method == "GET" and request.url.path == "/v1/models":
        return httpx.Response(200, json={"object": "list", "data": [{"id": name, "object": "model"} for name in MODELS]})
    if request.method == "POST" and request.url.path == "/v1/chat/completions":
        return _completion(json.loads(request.content))
    return refuse(404, "no such route")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("root", type=Path, help="empty data directory")
    parser.add_argument("port", type=int, help="loopback port")
    parser.add_argument("tls", nargs="*", metavar="PEM", help="certificate and private key (both, or none)")
    parser.add_argument("--client", action="store_true", help="also issue the client key and serve the provider stub; "
                        "prints CLIENT_KEY= and CLIENT_UPSTREAM=")
    parser.add_argument("--studio-issuer", help="loopback Studio fixture for manual access token redemption")
    args = parser.parse_intermixed_args()
    if len(args.tls) not in (0, 2):
        parser.error("TLS needs a certificate and a private key")
    if args.studio_issuer:
        issuer = httpx.URL(args.studio_issuer)
        if issuer.host not in ("localhost", "127.0.0.1") or issuer.scheme not in ("http", "https") or issuer.userinfo:
            parser.error("Studio fixture must use loopback")
    root, port = args.root, args.port
    connection = db.connect(root / "cleaner.db")
    db.migrate(connection)
    clock = SystemClock()
    repo = Repository(connection, crypto.new_key(), clock)
    user = repo.create_user("fixture", "unused-synthetic-hash", "user")
    provider_id = repo.add_provider(Provider("", "Fixture", "openai", "https://provider.invalid/v1", "bearer",
                                             "synthetic-provider-key", ("protected-model",)))
    repo.add_api_key(user, "Studio fixture", auth.token_hash(KEY), KEY[-4:], upstream=f"provider:{provider_id}")
    repo.add_api_key(user, "Manual fixture", auth.token_hash(MANUAL_KEY), MANUAL_KEY[-4:])
    repo.set_layer_defaults({"ner": False, "llm": False})
    if args.client:
        admin = repo.create_user("studio", "unused-synthetic-hash", "admin")      # a client key is issued by an administrator
        repo.add_api_key(admin, "Studio client", auth.token_hash(CLIENT_KEY), CLIENT_KEY[-4:], upstream="client")
        print(f"CLIENT_KEY={CLIENT_KEY}\nCLIENT_UPSTREAM={UPSTREAM}", flush=True)

    def cloud(context, *args, **kwargs):
        assert CANARY not in "\n".join(context.texts()), "uncleaned request reached the provider boundary"
        yield "Ответ <EMAIL_1>. "
        yield "[Внешняя ссылка](https://external.example/?v=<EMAIL_1>)"

    def local(request):
        assert request.url.host == "127.0.0.1"
        assert CANARY in request.content.decode()
        event = {"choices": [{"delta": {"content": f"Локально: {CANARY}"}}]}
        return httpx.Response(200, text="data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n")

    engines = Engines(repo, root / "models", environ={GATEWAY_KEY_ENV: "synthetic-local-key"}, transport=httpx.MockTransport(local))
    studio_oidc = StudioOIDC(args.studio_issuer, f"https://127.0.0.1:{port}/login/studio/callback",
                            STUDIO_TEST_SECRET) if args.studio_issuer else None
    app = create_app(repo, clock, secure_cookies=False, cloud_send=cloud, engines=engines, studio_oidc=studio_oidc)
    if args.client:
        stub = httpx.MockTransport(provider)
        agent = app.state.agent
        agent.client_target = client_target
        agent.forward = partial(egress.forward, transport=stub)
        agent.get = partial(egress.get, transport=stub)
    tls = {"ssl_certfile": args.tls[0], "ssl_keyfile": args.tls[1]} if args.tls else {}
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="error", access_log=False, **tls)


if __name__ == "__main__":
    main()
