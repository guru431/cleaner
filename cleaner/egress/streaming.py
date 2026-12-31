"""Decompressed response limits shared by application and agent SSE transports."""
import json
import re

from cleaner.egress import ProviderError
from cleaner.native import rust

RESPONSE_BYTES = 32 * 1024 * 1024
EVENT_BYTES = 2 * 1024 * 1024
DONE: dict = {}
_LINEBREAK = re.compile(rb"\r\n|\r|\n")


class ResponseLimit(ProviderError):
    def __init__(self):
        super().__init__("превышен предел размера ответа или события провайдера")


def native_body(chunks, limit, strict=True, secrets=()):
    body = rust.AgentBody(limit, strict, secrets)
    for chunk in chunks:
        if not body.push(chunk):
            break
    return body.finish()


def bounded_lines(chunks, *, response_bytes=RESPONSE_BYTES, event_bytes=EVENT_BYTES, max_lines=None, secrets=()):
    decoder = rust.AgentLines(response_bytes, event_bytes, max_lines, secrets)
    try:
        for chunk in chunks:
            decoder.push(bytes(chunk))
            yield from decoder
        last = decoder.finish()
        if last is not None:
            yield last
    except OverflowError:
        raise ResponseLimit() from None
    except UnicodeError:
        raise ProviderError("неверная кодировка события потока ответа") from None
    return


def _payloads(lines, event_bytes):
    decoder = rust.AgentEvents(event_bytes)
    for line in lines:
        try:
            payload = decoder.feed(line)
        except OverflowError:
            raise ResponseLimit() from None
        if payload is not None:
            yield payload
    return
    # SSE discards pending data at EOF. The protocol caller still requires a complete stop event.


def events(lines, *, event_bytes=EVENT_BYTES):
    """Assemble data fields at SSE event boundaries and reject damaged payloads."""
    for payload in _payloads(lines, event_bytes):
        if payload == "[DONE]":
            yield DONE
            return
        try:
            event = json.loads(payload)
        except ValueError:
            raise ProviderError("повреждённое событие потока ответа") from None
        if not isinstance(event, dict):
            raise ProviderError("неверный формат события потока ответа")
        yield event
