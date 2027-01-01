"""OpenAI-совместимый протокол: POST {адрес}/chat/completions, ответ — события «data: {…}», конец — «data: [DONE]»."""
from __future__ import annotations

from typing import TYPE_CHECKING

from cleaner.native import rust

if TYPE_CHECKING:
    from cleaner.core.pipeline import OutgoingContext
    from cleaner.egress.cloud import Connection


def request(ctx: OutgoingContext, connection: Connection) -> tuple[str, dict[str, str], dict]:
    return rust.agent_endpoint("chat", ctx, connection.base_url, connection.max_tokens, dict(connection.extra_body), "")


def text(event: dict) -> str | None:
    """Фрагмент ответа. Рассуждения модели (reasoning_content у DeepSeek) не показываются."""
    return rust.agent_provider_text(event, True)


def finished(event: dict) -> bool:
    """Провайдер назвал причину остановки: ответ кончился, а не оборвался."""
    return bool(finish_reason(event))


def _choice(event: dict) -> dict:
    return rust.agent_choice(event)


def finish_reason(event: dict) -> str | None:
    return _choice(event).get("finish_reason")
