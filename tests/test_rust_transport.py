"""Compatibility at the agent history, restoration and local model boundaries."""
import json
from types import SimpleNamespace

import httpx
import pytest

from cleaner import agent_service, local_llm
from cleaner.core import pipeline
from cleaner.core.agent import coverage, ledger, stream, walk
from cleaner.core.agent.protocol import PROTOCOLS
from cleaner.egress import cloud, streaming

RUST = agent_service.rust


@pytest.mark.parametrize("name", PROTOCOLS)
def test_wire_rechecks_body_and_transport_separately(name, state, settings):
    proto = PROTOCOLS[name]
    key = "input" if name == "responses" else "messages"
    body = {key: [{"role": "user", "content": "пример"}], "model": "demo", "unknown": {"field": 21}}
    path = "/v1/messages" if name == "anthropic" else "/responses" if name == "responses" else "/chat/completions"
    headers = {"authorization": "Bearer synthetic", "accept": "application/json", "X-Api-Key": "private",
               "Proxy-Authorization": "private", "Cookie": "private", "Set-Cookie": "private"}
    request, leaks = pipeline.build_agent_outgoing(
        state, settings, chat_id=state.chat_id, provider_id="test", path=path, protocol=proto.name,
        query="beta=true" if name == "anthropic" else "", headers=headers, allowed=proto.headers | {"authorization"},
        body=body, checked=["extra"],
    )
    assert not leaks
    query, transport = pipeline.agent_transport(request.query, request.headers, path)
    expected = (*request.checked, *transport, *coverage.checked(body, name, request.frozen))
    assert dict(request.headers) == {"authorization": "Bearer synthetic", "accept": "application/json"}
    assert "Bearer synthetic" not in expected and "private" not in expected
    assert RUST.agent_recheck(request) == (query, expected)


def test_client_outline_preserves_receipt_positions_across_directions(state, settings):
    body = {"messages": [
        {"role": "system", "content": "подсказка"}, {"role": "user", "content": "проверить"},
        {"role": "assistant", "reasoning_content": "заметка", "content": "готово",
         "tool_calls": [{"id": "p", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "p", "content": "результат"},
    ], "tools": [{"type": "function", "function": {"name": "lookup"}}]}
    prepared = agent_service._Prepared(bytes(range(32)), settings, state, {"in": [], "out": []})
    history = RUST.AgentHistory("chat", body, prepared, [], lambda *args: {}, walk.Unit)
    outline = history.outline(body, "правило")
    assert outline["tools"] == 1
    assert [row["role"] for row in outline["messages"]][-3:] == ["user", "assistant", "tool"]
    assistant = outline["messages"][-2]
    assert assistant["blocks"] and assistant["calls"] and isinstance(assistant["reasoning"], int)
    assert RUST.agent_chat_options(body) == (1, ["lookup"])


def test_session_and_permitted_tool_names_follow_the_protocol():
    headers = {"thread-id": "thread", "session-id": "other", "x-claude-code-agent-id": "demo"}
    assert RUST.agent_session("responses", headers, "session-id") == ("thread", True)
    assert RUST.agent_session("anthropic", headers, "session-id") == ('["other","demo",""]', False)
    headers["x-cleaner-conversation-id"] = "явно"
    assert RUST.agent_session("responses", headers, "session-id") == ("явно", False)
    assert RUST.agent_hold_names("search, docs:read ", 2) == ["search", "docs:read"]
    for bad in ("search,,docs", "one,two,three", "x" * 65, "не-ASCII"):
        assert RUST.agent_hold_names(bad, 2) is None


@pytest.mark.parametrize("name", PROTOCOLS)
def test_exchange_replays_old_and_fresh_parts_identically(name, state, settings, clock):
    proto = PROTOCOLS[name]
    secret = bytes(range(32))
    key = SimpleNamespace(hold_secrets=True, layers={})
    part = "input_text" if name == "responses" else "text"
    messages = [
        {"role": "user", "content": [{"type": part, "text": "почта demo@"},
                                     {"type": part, "text": "example.org", "extra": {"label": "проба"}}]},
        {"role": "assistant", "content": "готово"},
    ]
    body = {"input" if name == "responses" else "messages": messages, "unknown": {"nested": ["🍃"]}}
    call = agent_service.AgentCall(key, None, name, "/test", "", {}, body)
    access = agent_service._Access("stub", cloud.Connection(proto.provider_protocol, "http://localhost", "bearer", "", 0),
                                   proto.headers)
    wires = {}
    repo = SimpleNamespace(on_chat_deleted=lambda fn: None, chat_secret=lambda chat: secret,
                           ledger_wire=lambda chat, conv, direction, keys: {
                               k: wires[direction, k] for k in keys if (direction, k) in wires
                           })
    service = agent_service.AgentService(repo, None, clock)
    if name == "responses":
        # Before assistant text normalization the digest was made with type=text.
        node = {"type": "text", "text": "готово"}
        old = ledger.block_digest(secret, name, "assistant", "text", node)
        wires["out", old] = json.dumps(node)

    def run():
        result, entries = service._clean(call, proto, state.chat_id, "c", access, state, settings, pipeline.Layers())
        assert b"demo@" not in result.out.body
        return (entries, result.out, result.repeated, result.trusted, result.unfamiliar, result.model_blocks,
                result.model_fresh, result.blocks, result.replaced, result.withheld)

    entries, *_ = run()
    assert entries
    wires.update({(row.direction, row.digest): row.wire for row in entries})
    assert run()[0] == []
    key.layers["ner"] = True
    assert len(run()[0]) == 2  # Group hashes include the enabled checks.


@pytest.mark.parametrize(("name", "events"), [
    ("chat", [{"choices": [{"index": 0, "delta": {"content": "письмо"}, "finish_reason": "stop"}]},
              {"choices": [], "usage": {"completion_tokens": 4, "prompt_tokens_details": {"cached_tokens": 2},
                                         "prompt_cache_hit_tokens": 3}}, "[DONE]"]),
    ("anthropic", [{"type": "message_start", "message": {"usage": {"input_tokens": 8}}},
                   {"type": "error", "error": {"type": "api_error"}}]),
    ("responses", [{"type": "response.output_text.delta", "output_index": 0, "delta": "ответ"}]),
])
def test_stream_terminal_status_and_partial_delivery(name, events, state, settings):
    proto = PROTOCOLS[name]
    lines = [line for event in events for line in
             ("data: " + (event if isinstance(event, str) else json.dumps(event)), "")]
    upstream = SimpleNamespace(lines=lambda: iter(lines))

    def run(close_at):
        final, chunks = [], []
        reader = proto.stream(state, settings)
        parts = agent_service.AgentService._events(proto, upstream, reader,
                                                  lambda ok, usage: final.append((ok, usage)))
        for chunk in parts:
            chunks.append(chunk)
            if len(chunks) == close_at:
                parts.close()
                break
        assert len(final) == 1
        return chunks, final, reader.pairs

    complete = run(0)
    assert complete[1][0][0] is (name == "chat")
    for cut in range(1, len(complete[0])):
        interrupted = run(cut)
        assert interrupted[0] == complete[0][:cut]


def test_multibyte_delta_overflow_and_partial_links(state, settings, monkeypatch):
    monkeypatch.setattr(stream, "LINK_BYTES", 55)

    def run():
        d = stream.DeltaRestorer(state, settings, original=str.upper, links=True)
        chunks = ["яблоко 🚀 ", '<img src="', "ю" * 24, "а" * 40, '"> ещё ', "ссылка [тут](", "x" * 65, ")\n", "я"]
        return [*(d.feed(chunk) for chunk in chunks), d.finish()]

    output = "".join(run())
    assert output.startswith("ЯБЛОКО 🚀 ") and output.endswith("\nЯ")
    assert "ю" * 24 in output and "x" * 65 in output


def test_bounded_chunks_preserve_redaction_and_reject_before_next_chunk():
    chunks = iter([b"abc", b"de", b"not read"])
    with pytest.raises(OverflowError):
        streaming.native_body(chunks, 4)
    assert next(chunks) == b"not read"
    body = RUST.AgentBody(1, True, [])
    with pytest.raises(OverflowError):
        body.push(b"xx")
    with pytest.raises(OverflowError):
        body.finish()
    wire = "строка токен".encode()
    for cut in range(1, len(wire)):
        assert streaming.native_body((wire[:cut], wire[cut:]), len(wire) - 2, False,
                                     ["токен".encode()]) == "строка ***".encode()


def test_streamed_redaction_and_filter_outcome():
    def run():
        events = [
            {"choices": [{"delta": {"content": "начало dem"}}]},
            {"choices": [{"delta": {"content": "o-token конец"}, "finish_reason": "content_filter"}]},
            {"choices": [], "usage": {"completion_tokens": 4}},
        ]
        raw = "".join(f"data: {json.dumps(event)}\n\n" for event in events).encode()
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=raw))
        connection = cloud.Connection("openai", "http://localhost", "bearer", "demo-token", 16)
        result = {}
        pieces = list(cloud.send(pipeline.probe_context("p", "m"), connection, None, None,
                                 transport=transport, outcome=result))
        assert "".join(pieces) == "начало *** конец"
        assert result == {"incomplete": "Ответ ограничен фильтром провайдера"}
        return pieces, result

    run()


def test_local_ocr_retry_and_strict_completion():
    def run():
        waits, sent, errors = [], [], []
        replies = iter([
            httpx.Response(503, json={"code": "loading"}, headers={"Retry-After": "1000"}),
            httpx.Response(503, json={"code": "overloaded"}, headers={"Retry-After": "-88"}),
            httpx.Response(503, json={"code": "loading"}, headers={"Retry-After": "later"}),
            httpx.Response(200, json={"markdown": "пример"}),
            httpx.Response(200, json={"choices": [{"message": {"content": "текст"}, "finish_reason": "content_filter"}]}),
        ])

        def receive(request):
            sent.append(json.loads(request.content))
            return next(replies)

        config = local_llm.LocalLLMConfig("http://localhost/v1", "demo", "sample")
        client = local_llm.LocalLLM(config, httpx.MockTransport(receive), sleep=waits.append)
        assert client.ocr_page(b"fake", "image/png") == "пример"
        assert waits == [60.0, 1.0, 10.0]
        with pytest.raises(local_llm.LocalLLMError) as caught:
            client.complete([], max_tokens=8, json_schema={"type": "object"})
        errors.append((caught.value.code, str(caught.value)))
        return sent, errors, waits

    sent, errors, _ = run()
    assert len(sent) == 5 and len(errors) == 1
