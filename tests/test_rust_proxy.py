"""Cross-language request, stream, cancellation and scoped DNS contracts."""
import gzip
from types import SimpleNamespace
import zlib

import pytest

from cleaner.agent_service import AgentRefused
from cleaner.egress import streaming
from cleaner.egress.watch import EgressRefused, Watch
from cleaner.native import rust
from tests.test_agent_boundaries import gateway  # noqa: F401 — fixture


def test_compressed_request_preserves_big_numbers_and_rejects_bad_envelopes():
    data = b'{"value":' + b"9" * 60 + b"}"
    raw = zlib.compress(data, wbits=-15)
    for encoding, body in (("gzip", gzip.compress(data[:8], mtime=0) + gzip.compress(data[8:], mtime=0)),
                           ("deflate", raw), ("deflate", zlib.compress(data))):
        assert rust.agent_decode_body(body, encoding, len(data), 2) == {"value": 10**60 - 1}
        with pytest.raises(AgentRefused) as refused:
            rust.agent_decode_body(body, encoding, len(data) - 1, 2)
        assert (refused.value.status, refused.value.reason) == (413, "body")
    for body in (raw[:-1], raw + b"extra", zlib.compress(data) * 2):
        with pytest.raises(AgentRefused) as refused:
            rust.agent_decode_body(body, "deflate", 512, 2)
        assert (refused.value.status, refused.value.reason) == (400, "body")
        assert "999" not in str(refused.value)


def test_native_sse_reader_never_requests_another_chunk_after_done():
    chunks = iter([b'data: {}\n\n', b'data: [DONE]\n\n', b'must not be read'])
    events = streaming.events(streaming.bounded_lines(chunks))
    event = next(events)
    assert event == {} and event is not streaming.DONE
    assert next(events) is streaming.DONE
    assert list(events) == [] and next(chunks) == b'must not be read'


def test_closing_unstarted_stream_records_once_even_if_provider_close_fails(gateway, repo, caplog):
    make, _ = gateway
    service, call = make(stream=True)
    closed = []

    def fail():
        closed.append(True)
        raise RuntimeError("sensitive provider message")

    service.forward = lambda *a, **k: SimpleNamespace(status=200, headers={}, close=fail, abort=lambda: None)
    reply = service.handle(call)
    active, = service._active_receipts
    assert service.receipt_pending(*active)
    reply.close()
    reply.close()
    assert not service.receipt_pending(*active) and closed == [True]
    receipt, = repo.agent_receipts(active[0])
    assert receipt["id"] == active[1] and receipt["reason"] == "stream_interrupted"
    assert "sensitive provider message" not in caplog.text


def test_nested_dns_scopes_restore_the_original_pin_and_never_grant_a_lookup_failure():
    def failed_report(*args):
        raise RuntimeError("audit is down")

    watch = Watch(lambda: [], failed_report, now=lambda: 0.0)
    outer = (None, ("192.0.2.1", 443))
    with watch.scope("outer.example"):
        watch.pin("OUTER.EXAMPLE.", "192.0.2.1")
        with pytest.raises(EgressRefused), watch.scope("inner.example"):
            watch.hook("socket.connect", outer)
        watch.hook("socket.connect", outer)
    with pytest.raises(EgressRefused):
        watch.hook("socket.connect", outer)
