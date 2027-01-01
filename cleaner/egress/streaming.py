"""Decompressed response limits shared by application and agent SSE transports."""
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
    return rust.agent_body(chunks, limit, strict, secrets)


def bounded_lines(chunks, *, response_bytes=RESPONSE_BYTES, event_bytes=EVENT_BYTES, max_lines=None, secrets=()):
    decoder = rust.AgentLines(response_bytes, event_bytes, max_lines, secrets)
    source = iter(chunks)
    try:
        while (line := decoder.read_from(source)) is not None:
            yield line
    except OverflowError:
        raise ResponseLimit() from None
    except UnicodeError:
        raise ProviderError("неверная кодировка события потока ответа") from None


def events(lines, *, event_bytes=EVENT_BYTES):
    """Assemble data fields at SSE event boundaries and reject damaged payloads."""
    decoder = rust.AgentEvents(event_bytes)
    source = iter(lines)
    try:
        while (event := decoder.read_from(source, DONE, ProviderError)) is not None:
            yield event
            if event is DONE:
                return
    except OverflowError:
        raise ResponseLimit() from None
