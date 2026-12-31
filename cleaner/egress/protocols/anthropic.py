"""Anthropic-совместимый протокол: POST {адрес}/v1/messages, ответ — события content_block_delta, конец — message_stop."""
from __future__ import annotations

from typing import TYPE_CHECKING

from cleaner.egress import StreamEnd
from cleaner.egress.protocols import provider_error
from cleaner.native import rust

if TYPE_CHECKING:
    from cleaner.core.pipeline import OutgoingContext
    from cleaner.egress.cloud import Connection

VERSION = "2023-06-01"


def request(ctx: OutgoingContext, connection: Connection) -> tuple[str, dict[str, str], dict]:
    return rust.agent_endpoint("anthropic", ctx, connection.base_url, connection.max_tokens,
                               dict(connection.extra_body), VERSION)


def text(event: dict) -> str | None:
    """Фрагмент ответа. Блоки рассуждений (thinking_delta) не показываются."""
    kind = event.get("type")
    if kind == "error":
        raise provider_error(event.get("error"))
    if kind == "message_stop":
        raise StreamEnd()
    return rust.agent_provider_text(event, False)


def finished(event: dict) -> bool:
    """Провайдер назвал причину остановки (message_delta) или закрыл сообщение: ответ кончился, а не оборвался."""
    kind = event.get("type")
    return kind == "message_stop" or (kind == "message_delta" and bool((event.get("delta") or {}).get("stop_reason")))
