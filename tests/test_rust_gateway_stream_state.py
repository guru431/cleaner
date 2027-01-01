"""Lifetimes of native agent buffers and the HTTP adapter contract."""
import gzip
import json
from types import SimpleNamespace
import weakref

import httpx
import pytest

from cleaner import agent_service, local_llm
from cleaner.core.agent.protocol import PROTOCOLS
from cleaner.egress import forward, streaming


@pytest.mark.parametrize(("name", "opening"), [
    ("anthropic", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
    ("chat", {"choices": [{"index": 1, "delta": {"role": "assistant"}}]}),
    ("responses", {"type": "response.output_text.delta", "output_index": 0, "delta": ""}),
])
def test_unfinished_text_buffers_do_not_retain_the_chat(name, opening, settings):
    class Snapshot:
        pass

    # Empty deltas must neither initialize the restoration tables nor keep a
    # cycle through a bound method on the stream. No GC sweep is needed.
    state = Snapshot()
    reference = weakref.ref(state)
    stream = PROTOCOLS[name].stream(state, settings)
    stream.feed(opening)
    del stream, state
    assert reference() is None


def test_interleaved_signed_blocks_keep_each_history_entry_separate(state, settings):
    stream = PROTOCOLS["anthropic"].stream(state, settings)
    for index in (0, 1):
        block = {"type": "thinking", "thinking": f"{index}:", "signature": ""}
        stream.feed({"type": "content_block_start", "index": index, "content_block": block})
    for value in ("пример", "🙂", "\n"):
        for index in (1, 0):
            delta = {"type": "thinking_delta", "thinking": value, "signature": str(index)}
            stream.feed({"type": "content_block_delta", "index": index, "delta": delta})
    for index in (0, 1):
        stream.feed({"type": "content_block_stop", "index": index})
    assert len(stream.pairs) == 2
    for index, (shown, stored) in enumerate(stream.pairs):
        assert shown == stored == {"type": "thinking", "thinking": f"{index}:пример🙂\n", "signature": str(index) * 3}


def test_reading_a_terminal_frame_does_not_consume_a_later_event(state, settings):
    events = iter(["data: " + json.dumps({"type": "message_stop"}), "", "unread"])
    protocol, final = PROTOCOLS["anthropic"], []
    stream = protocol.stream(state, settings)
    result = agent_service.AgentService._events(
        protocol, SimpleNamespace(lines=lambda: events), stream, lambda ok, usage: final.append((ok, usage)),
    )
    assert list(result) == [protocol.sse({"type": "message_stop"})]
    assert final == [(True, {})] and next(events) == "unread"


def test_sse_readers_stop_permanently_after_close_and_overflow():
    chunks = iter([b"data: {}\n\n", b"unread"])
    events = streaming.events(streaming.bounded_lines(chunks))
    assert next(events) == {}
    events.close()
    assert list(events) == [] and next(chunks) == b"unread"

    lines = iter(["data: 123", "data: 4", "", "data: {}"])
    events = streaming.events(lines, event_bytes=4)
    with pytest.raises(streaming.ResponseLimit):
        next(events)
    assert list(events) == [] and next(lines) == ""


def test_large_choice_count_is_preserved_without_allocation(state, settings):
    reader = PROTOCOLS["chat"].stream(state, settings)
    reader.expected_choices, _ = forward.rust.agent_chat_options({"n": 10**80})
    reader.feed({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    assert not reader.all_choices()
    assert not reader.finished({})


@pytest.mark.parametrize(("failure", "delivery"), [
    (httpx.ReadTimeout, "unknown"), (httpx.WriteError, "unknown"),
    (httpx.RemoteProtocolError, "unknown"), (httpx.ConnectTimeout, "not_sent"),
    (httpx.ConnectError, "not_sent"),
])
def test_forward_failure_preserves_delivery_without_request_details(failure, delivery):
    error = forward.rust.agent_forward_error(failure("synthetic-secret"), httpx)
    assert error.delivery == delivery
    assert isinstance(error, forward.ProviderTimeout) == issubclass(failure, httpx.TimeoutException)
    assert "synthetic-secret" not in repr(error)


def test_local_retry_uses_the_decoded_body_and_preserves_retry_after():
    busy = json.dumps({"code": "overloaded"}).encode()
    responses = iter([
        httpx.Response(503, content=gzip.compress(busy, mtime=0),
                       headers={"Content-Encoding": "gzip", "Retry-After": "13"}),
        httpx.Response(200, json={"markdown": "готово"}),
    ])
    delays = []
    client = local_llm.LocalLLM(
        local_llm.LocalLLMConfig("http://localhost/v1", "fixture", "example"),
        httpx.MockTransport(lambda request: next(responses)), sleep=delays.append,
    )
    assert client.ocr_page(b"fake", "image/png") == "готово"
    assert delays == [13.0]
