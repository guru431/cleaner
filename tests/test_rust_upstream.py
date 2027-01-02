"""Transport adapters hand off ownership, cancellation and scoped state to Rust."""
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest

from cleaner import agent_service, local_llm, models
from cleaner.core.pipeline import probe_context
from cleaner.egress import cloud, forward, studio_oidc, watch
from cleaner.egress.protocols import anthropic, openai, responses
from cleaner.native import rust


def test_broken_response_close_releases_the_lease_once():
    calls = []

    def broken():
        calls.append("response")
        raise OSError("close failed")

    response = SimpleNamespace(status_code=200, headers={}, close=broken)
    client = SimpleNamespace(close=lambda: calls.append("client"))
    upstream = forward.Upstream(client, response, (), owns_client=True, release=lambda: calls.append("release"))
    with pytest.raises(OSError):
        upstream.close()
    upstream.abort()
    upstream.close()
    assert calls == ["response", "client", "release"]


def test_eviction_failure_cannot_leave_the_new_pinned_client_busy():
    pool, closed = rust.AgentPool(), []

    def make(scheme):
        def close():
            closed.append(scheme)
            if len(closed) == 1:
                raise OSError("close failed")

        return SimpleNamespace(close=close)

    url = urlsplit("https://provider.example/v1")
    _, release = pool.acquire(url, "192.0.2.1", make, 1)
    release()
    with pytest.raises(OSError):
        pool.acquire(url, "192.0.2.2", make, 1)
    assert pool["https://provider.example:443@192.0.2.2"].users == 0
    pool.close()
    assert closed == ["https", "https"] and len(pool) == 0


@pytest.mark.parametrize("stream", [False, True])
def test_provider_read_timeout_preserves_no_secret_and_stops_the_iterator(stream):
    def chunks():
        yield b"data: {}\n"
        raise httpx.ReadTimeout("synthetic-secret")

    response = SimpleNamespace(status_code=200, headers={}, iter_bytes=chunks)
    upstream = forward.Upstream(None, response, (), owns_client=False)
    with pytest.raises(forward.ProviderTimeout) as error:
        if stream:
            lines = upstream.lines()
            assert next(lines) == "data: {}"
            next(lines)
        else:
            upstream.read(1024)
    assert "synthetic-secret" not in repr(error.value)
    if stream:
        assert list(lines) == []


def test_local_answer_translation_of_damaged_and_interrupted_sse():
    replies = iter([b"data: bad\n\n", b'data: {"choices":[{"delta":{"content":"part"}}]}\n\n'])
    client = local_llm.LocalLLM(
        local_llm.LocalLLMConfig("http://localhost/v1/", "demo", "synthetic"),
        httpx.MockTransport(lambda request: httpx.Response(200, content=next(replies))),
    )
    opened = []
    for reason in ("bad_response", "unavailable"):
        answer = client.answer_stream([], max_tokens=8, cancel=Event(), outcome={}, on_open=opened.append)
        with pytest.raises(local_llm.LocalLLMError) as error:
            if reason == "unavailable":
                assert next(answer) == "part"
            next(answer)
        assert error.value.code == reason and list(answer) == []
    assert len(opened) == 2


@pytest.mark.parametrize(("adapter", "connection", "terminal"), [
    (anthropic, "anthropic", {"type": "message_delta", "delta": {"stop_reason": "max_tokens"}}),
    (openai, "openai", {"choices": [{"index": 0, "finish_reason": "stop"}]}),
    (responses, "responses", {"type": "response.completed"}),
])
def test_protocol_request_matches_the_payload_checked_for_delivery(adapter, connection, terminal):
    profile = cloud.Connection(connection, "https://model.example/v1/", "bearer", "example", 42, {"temperature": 0})
    context = probe_context("demo", "probe")
    url, headers, body = adapter.request(context, profile)
    _, checked_url, sent, checked_body = rust.cloud_outbound(context, profile, None, None)
    assert url == checked_url and body == checked_body
    assert sent == {**headers, "Authorization": "Bearer example"}
    assert adapter.finished(terminal) and not adapter.finished({})


def test_http_decoder_stops_before_damaged_data_after_done():
    chunks = iter([b'data: {"choices":[{"delta":{"content":"piece"}}]}\r',
                   b'\n\r\ndata: [DONE]\n\n\xff\n', b"unread"])
    response = SimpleNamespace(status_code=200, iter_bytes=lambda: chunks)
    answer = rust.ModelAnswer.from_response(response, "openai", None, None, "")
    assert list(answer) == ["piece"] and next(chunks) == b"unread"


def test_scoped_dns_resolver_exception_does_not_disable_future_lookups():
    attempts = []

    def resolve(name, port, **kwargs):
        attempts.append(name)
        if len(attempts) == 1:
            raise OSError("temporary")
        return [(None, None, None, None, ("192.0.2.1", port))]

    guard = watch.Watch(lambda: ["demo.example"], lambda *args: None, resolve, now=lambda: 0.0)
    for _ in range(2):
        guard.hook("socket.getaddrinfo", ("demo.example", 443))
    guard.hook("socket.connect", (None, ("192.0.2.1", 443)))
    assert attempts == ["demo.example"] * 2


def test_scope_can_only_restore_an_outer_pin_on_its_own_thread():
    guard = watch.Watch(lambda: [], lambda *event: None, now=lambda: 0.0)
    address = (None, ("192.0.2.1", 443))
    with guard.scope("outer.example"):
        guard.pin("outer.example", "192.0.2.1")
        inner = guard.scope("inner.example")
        with inner, ThreadPoolExecutor(max_workers=1) as pool:
            with pytest.raises(ValueError):
                pool.submit(inner.__exit__, None, None, None).result(timeout=2)
            assert pool.submit(guard.decide, "socket.connect", address).result(timeout=2) == "private"
            assert guard.decide("socket.connect", address) == "private"
        assert guard.decide("socket.connect", address) is None
    assert guard.decide("socket.connect", address) == "private"


def test_download_cache_restores_environment_and_removes_only_its_directory(tmp_path, monkeypatch):
    names = ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_HOME", "HF_HUB_DISABLE_TELEMETRY",
             "HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "HF_XET_CACHE")
    for name in names:
        monkeypatch.setenv(name, "1")
    monkeypatch.delenv("HF_HOME", raising=False)
    with pytest.raises(RuntimeError), models.download_cache(tmp_path):
        cache = Path(os.environ["HF_HOME"])
        assert cache.parent == tmp_path and cache.is_dir()
        assert "HF_HUB_OFFLINE" not in os.environ
        assert os.environ["HF_HUB_CACHE"] == str(cache / "hub")
        assert os.environ["HF_XET_CACHE"] == str(cache / "xet")
        raise RuntimeError("interrupted")
    assert not cache.exists() and "HF_HOME" not in os.environ
    assert all(os.environ[name] == "1" for name in names if name != "HF_HOME")


def test_gliner_source_is_private_and_never_converted_without_verification(tmp_path):
    staged = []

    def snapshot(name, *, revision, local_dir, allow_patterns):
        assert "pytorch_model.bin" in allow_patterns
        staged.append(local_dir)
        (local_dir / "gliner_config.json").write_text("{}", encoding="utf-8")

    target = tmp_path / "model"
    target.mkdir()
    with pytest.raises(ValueError, match="GLiNER"):
        rust.model_fetch(models.GLINER_DIR, target, snapshot, lambda *args: pytest.fail("unverified model"))
    assert len(staged) == 1 and not staged[0].exists() and list(tmp_path.iterdir()) == [target]


def test_detached_request_does_not_display_secret_or_reuse_delivery_state(settings, state):
    def prepared():
        return agent_service._Prepared(b"synthetic-secret", settings, state, {"in": [], "out": []})

    first, second = prepared(), prepared()
    first.pending.append("demo")
    first.delivery = "responded"
    assert second.pending == [] and second.delivery == "not_sent"
    assert "synthetic-secret" not in repr(first)


def test_native_response_and_connection_keep_private_values_out_of_repr():
    reply = agent_service.AgentReply(200, {}, b"synthetic-original")
    assert reply.body == b"synthetic-original" and "synthetic-original" not in repr(reply)
    args = ("openai", "https://provider.example", "bearer", "synthetic-token", 42)
    left = cloud.Connection(*args)
    right = cloud.Connection(*args)
    assert left == right and "synthetic-token" not in repr(left)
    assert left.extra_body is not right.extra_body
    with pytest.raises(AttributeError):
        left.base_url = "https://other.example"


def test_malformed_oidc_values_are_refused_before_transport(clock, monkeypatch):
    issuer = studio_oidc.StudioOIDC("https://studio.example", "https://cleaner.example/login/studio/callback", "a" * 43)
    monkeypatch.setattr(studio_oidc.StudioOIDC, "_request", lambda *a, **k: pytest.fail("unexpected request"))
    with pytest.raises(studio_oidc.Refused):
        issuer.exchange("\ud800", "demo", "nonce", clock.now())
    with pytest.raises(studio_oidc.Refused):
        issuer.manual_identity("\ud800")
