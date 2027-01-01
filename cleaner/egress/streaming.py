"""Decompressed response limits shared by application and agent SSE transports."""
from cleaner.egress import ProviderError
from cleaner.native import rust

RESPONSE_BYTES = 32 * 1024 * 1024
EVENT_BYTES = 2 * 1024 * 1024
DONE: dict = {}


class ResponseLimit(ProviderError):
    def __init__(self):
        super().__init__("превышен предел размера ответа или события провайдера")


def native_body(chunks, limit, strict=True, secrets=()):
    return rust.agent_body(chunks, limit, strict, secrets)


def bounded_lines(chunks, *, response_bytes=RESPONSE_BYTES, event_bytes=EVENT_BYTES, max_lines=None, secrets=()):
    return rust.AgentReader.lines(chunks, response_bytes, event_bytes, max_lines, secrets)


def events(lines, *, event_bytes=EVENT_BYTES):
    """Assemble data fields at SSE event boundaries and reject damaged payloads."""
    return rust.AgentReader.events(lines, event_bytes)
