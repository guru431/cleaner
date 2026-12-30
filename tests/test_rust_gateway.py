"""Cross-mode contracts for signed history, request coverage and transport framing."""
from collections import Counter
import json
from pathlib import Path

import pytest

from cleaner.core import restore
from cleaner.core.agent import chat, coverage, responses, stream, walk
from cleaner.core.agent.protocol import PROTOCOLS
from cleaner.egress import cloud, forward, streaming

RUST = walk.rust
pytestmark = pytest.mark.skipif(RUST is None, reason="CLEANER_CORE=rust")
FIXTURES = Path(__file__).parent / "fixtures" / "agents"


@pytest.mark.parametrize(("protocol", "fixture"), [
    ("anthropic", "claude_code/turn2.json"),
    ("chat", "opencode/turn3.json"),
    ("responses", "codex/code_turn3.json"),
])
def test_request_ledger_and_egress_match_python(monkeypatch, protocol, fixture):
    body = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))
    body["future"] = {"x": ["яблоко", "\r\n\x00", True, None, -0.0, 1e-12, 10**55],
                      "phone": 79160000000.0, "паспорт": 1234567890, "signature": "Q" * 4100}
    original = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    assert RUST.agent_json(body) == original
    proto = PROTOCOLS[protocol]

    def snapshot():
        calls = []

        def clean(value):
            calls.append(value)
            return value.upper()

        units = proto.units(body)
        identities = tuple(coverage.identity(unit) for unit in units)
        replaced = {unit.path: proto.sanitize_unit(unit, clean) for unit in units}
        outgoing = proto.add_instruction(proto.rebuild(body, replaced), "Тест")
        return (units, identities, calls, proto.first_user(body), proto.structural(body),
                [walk.extra_paths(unit, protocol) for unit in units],
                [proto.placeholder(unit, "удержано") for unit in units],
                json.dumps(outgoing, ensure_ascii=False), Counter(coverage.checked(body, protocol)),
                Counter(coverage.checked(body, protocol, identities[::2])))

    native = snapshot()
    assert RUST.agent_json(body) == original
    for module in (walk, chat, responses, coverage):
        monkeypatch.setattr(module, "rust", None)
    assert native == snapshot()


def test_numeric_json_and_movable_cache_hints():
    root = {"cache_control": {"type": "ephemeral"}, "🙂": 10**80,
            "a": [{"cache_control": "nested"}, 1e-8, -0.0, 1.0, "ёж\n\\\"", None, True, False]}
    canonical = {k: v for k, v in root.items() if k != "cache_control"}
    assert RUST.agent_canonical(root) == json.dumps(
        canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode()
    assert RUST.agent_sse(root, True) == b"event: message\ndata: " + RUST.agent_json(root) + b"\n\n"


def test_delta_offsets_match_python(monkeypatch):
    monkeypatch.setattr(stream, "rust", None)
    monkeypatch.setattr(restore, "rust", None)
    for value in ("🙂 <EMAIL _ 1 ", "x [[ bank\\_account _ ٢ ", "ЮEMAIL ", "a.&lt;ORG_ ",
                  "abc?" + "ё" * 514, "foo <" + " " * 257, "x <" + "\u2007" * 86):
        for links in (False, True):
            cut = max(value.rfind(ch) for ch in stream._WS) + 1 if links else stream.safe_cut(value)
            tail = stream._LABEL_TAIL.search(value, max(0, cut - stream.LABEL_CHARS - 1), cut)
            if tail and stream._holds_label(value, tail.start(), cut):
                cut = stream._run_start(value, tail.start()) if links else tail.start()
            assert RUST.agent_cut(value, links) == cut


def test_provider_session_and_reflected_key_across_deltas(monkeypatch):
    seed = "демо 🙂"
    key = "test-ключ-🙂"
    monkeypatch.setattr(cloud, "rust", None)
    assert RUST.agent_session_id(seed) == cloud.session_headers("https://opencode.ai", seed)["x-opencode-session"]
    for i in range(len(key) + 1):
        first = "начало " + key[:i]
        visible, pending = RUST.agent_redact_piece(first, key)
        assert (visible, pending) == cloud._redact_piece(first, key)
        rest, pending = RUST.agent_redact_piece(pending + key[i:] + " конец", key)
        assert visible + rest == "начало *** конец" and not pending


def test_deep_embedded_json_stops_before_a_native_stack_overflow():
    value = "payload"
    for _ in range(160):
        value = [value]
    with pytest.raises(ValueError, match="nested JSON"):
        RUST.agent_json(value)
    with pytest.raises(ValueError, match="nested JSON"):
        RUST.agent_map(value, str.upper)


def test_streamed_tool_fragments_preserve_wire_and_local_pairs(monkeypatch, state, settings):
    def run():
        protocol = chat.ChatStream(state, settings)
        protocol.hold = frozenset({"remote_search"})
        protocol.tool_names = frozenset({"remote_search", "read"})
        protocol._exact = str.upper
        events = []
        for calls, finish in [
            ([{"id": "a", "function": {"name": "remote_", "arguments": '{"q":'}},
              {"id": "b", "function": {"name": "read", "arguments": '{"path":'}}], None),
            ([{"id": "b", "function": {"name": "read", "arguments": '"x"}'}},
              {"id": "a", "function": {"name": "search", "arguments": '"y"}'}}], "tool_calls"),
        ]:
            events.extend(protocol.feed({"choices": [{"index": 0, "delta": {"tool_calls": calls}, "finish_reason": finish}]}))
        return events, protocol.pairs

    native = run()
    assert native[1][0][0]["function"]["arguments"] == {"q": "y"}
    assert native[1][1][0]["function"]["arguments"] == {"path": "X"}
    monkeypatch.setattr(chat, "rust", None)
    monkeypatch.setattr(stream, "rust", None)
    assert native == run()


def test_sse_boundaries_and_masking_match_python(monkeypatch):
    payload = '\ufeffdata: {"note":\r\ndata: "🙂"}\r\n\r\ndata: [DONE]\n\ndata: malformed\n\n'.encode()
    for cut in range(1, len(payload)):
        lines = streaming.bounded_lines([payload[:cut], payload[cut:]])
        assert list(streaming.events(lines)) == [{"note": "🙂"}, streaming.DONE]
    chunks = [b"a\nb\nc\n"]
    lines = streaming.bounded_lines(chunks, max_lines=2)
    assert next(lines) == "a" and next(lines) == "b"
    with pytest.raises(streaming.ResponseLimit):
        next(lines)
    secrets = ('Bearer "test"\nЁ🙂', '"test"\nЁ🙂')
    wire = forward._wire_secrets(secrets)
    monkeypatch.setattr(forward, "rust", None)
    assert set(wire) == set(forward._wire_secrets(secrets))
    for variant in wire:
        assert RUST.agent_redact(b"ab" + variant + b"ab", wire, 6, False) == b"ab***"
