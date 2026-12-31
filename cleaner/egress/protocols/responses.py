"""OpenAI Responses: POST {адрес}/responses, ответ — события response.output_text.delta, конец — response.completed
(план 5В: подключения OpenAI API и моделей OpenCode Go, которые отвечают только на /v1/responses)."""
from __future__ import annotations

from typing import TYPE_CHECKING

from cleaner.egress import ProviderError
from cleaner.egress.protocols import provider_error
from cleaner.native import rust

if TYPE_CHECKING:
    from cleaner.core.pipeline import OutgoingContext
    from cleaner.egress.cloud import Connection


def request(ctx: OutgoingContext, connection: Connection) -> tuple[str, dict[str, str], dict]:
    return rust.agent_endpoint("responses", ctx, connection.base_url, connection.max_tokens, dict(connection.extra_body), "")


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise ProviderError("неверный формат события потока ответа")
    return value


class TextStream:
    """Сверяет дельты с итогами частей, сообщений и ответа."""

    def __init__(self) -> None:
        self._native = rust.AgentProviderStream()

    def text(self, event: dict) -> str | None:
        kind = event.get("type")
        if kind == "error":
            raise provider_error({"code": event.get("code"), "message": event.get("message")})
        if kind == "response.failed":
            raise provider_error(_object(event.get("response", {})).get("error"))
        try:
            return self._native.feed(event)
        except ValueError as exc:
            reason = {
                "index": "провайдер изменил индекс сообщения",
                "final": "итоговый текст провайдера расходится с потоком",
                "delta": "провайдер вернул неверный фрагмент текста",
            }.get(str(exc), "неверный формат события потока ответа")
            raise ProviderError(reason) from None


def finished(event: dict) -> bool:
    return event.get("type") in ("response.completed", "response.incomplete")
