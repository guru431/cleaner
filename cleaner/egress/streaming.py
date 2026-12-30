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


def _decode(line: bytes, secrets: tuple[str, ...]) -> str:
    try:
        value = line.decode("utf-8")
    except UnicodeDecodeError:
        raise ProviderError("неверная кодировка события потока ответа") from None
    for secret in secrets:
        value = value.replace(secret, "***")
    return value


def native_body(chunks, limit, strict=True, secrets=()):
    body = rust.AgentBody(limit, strict, secrets)
    for chunk in chunks:
        if not body.push(chunk):
            break
    return body.finish()


def bounded_lines(chunks, *, response_bytes=RESPONSE_BYTES, event_bytes=EVENT_BYTES, max_lines=None, secrets=()):
    if rust is not None:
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
    masks = tuple(secret.decode("utf-8") for secret in secrets)
    pending, total, count = bytearray(), 0, 0
    for chunk in chunks:
        total += len(chunk)
        if total > response_bytes:
            raise ResponseLimit()
        previous = len(pending)
        pending.extend(chunk)
        start = 0
        for boundary in _LINEBREAK.finditer(pending, max(0, previous - 1)):
            if boundary.group() == b"\r" and boundary.end() == len(pending):
                break  # CRLF may span two chunks.
            count += 1
            if boundary.start() - start > event_bytes or max_lines is not None and count > max_lines:
                raise ResponseLimit()
            yield _decode(pending[start:boundary.start()], masks)
            start = boundary.end()
        del pending[:start]
        if len(pending) - pending.endswith(b"\r") > event_bytes:
            raise ResponseLimit()
    if pending:
        if max_lines is not None and count >= max_lines:
            raise ResponseLimit()
        yield _decode(pending.rstrip(b"\r"), masks)


def _payloads(lines, event_bytes):
    if rust is not None:
        decoder = rust.AgentEvents(event_bytes)
        for line in lines:
            try:
                payload = decoder.feed(line)
            except OverflowError:
                raise ResponseLimit() from None
            if payload is not None:
                yield payload
        return
    data = []
    size = 0
    for number, line in enumerate(lines):
        if number == 0:
            line = line.removeprefix("\ufeff")
        if line == "data" or line.startswith("data:"):
            value = line[5:].removeprefix(" ")
            size += len(value.encode("utf-8")) + 1
            if size > event_bytes + 1:
                raise ResponseLimit()
            data.append(value)
        elif not line and data:
            payload = "\n".join(data).strip()
            data.clear()
            size = 0
            if payload:
                yield payload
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
