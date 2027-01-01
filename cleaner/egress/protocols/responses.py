"""OpenAI Responses: POST {адрес}/responses, ответ — события response.output_text.delta, конец — response.completed
(план 5В: подключения OpenAI API и моделей OpenCode Go, которые отвечают только на /v1/responses)."""
from __future__ import annotations

from typing import TYPE_CHECKING

from cleaner.native import rust

if TYPE_CHECKING:
    from cleaner.core.pipeline import OutgoingContext
    from cleaner.egress.cloud import Connection


def request(ctx: OutgoingContext, connection: Connection) -> tuple[str, dict[str, str], dict]:
    return rust.agent_endpoint("responses", ctx, connection.base_url, connection.max_tokens, dict(connection.extra_body), "")


# Сверяет дельты с итогами частей, сообщений и ответа.
TextStream = rust.AgentProviderStream


def finished(event: dict) -> bool:
    return event.get("type") in ("response.completed", "response.incomplete")
