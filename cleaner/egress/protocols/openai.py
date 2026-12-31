"""OpenAI-совместимый протокол: POST {адрес}/chat/completions, ответ — события «data: {…}», конец — «data: [DONE]»."""
from __future__ import annotations

from typing import TYPE_CHECKING

from cleaner.egress import ProviderError
from cleaner.egress.protocols import provider_error
from cleaner.native import rust

if TYPE_CHECKING:
    from cleaner.core.pipeline import OutgoingContext
    from cleaner.egress.cloud import Connection


def request(ctx: OutgoingContext, connection: Connection) -> tuple[str, dict[str, str], dict]:
    return rust.agent_endpoint("chat", ctx, connection.base_url, connection.max_tokens, dict(connection.extra_body), "")


def _read(fn, *args):
    try:
        return fn(*args)
    except ValueError as exc:
        if str(exc) == "choices":
            raise ProviderError("провайдер вернул неверное число вариантов ответа") from None
        if str(exc) == "index":
            raise ProviderError("провайдер вернул неожиданный индекс варианта ответа") from None
        raise ProviderError("провайдер вернул неверный фрагмент текста") from None


def text(event: dict) -> str | None:
    """Фрагмент ответа. Рассуждения модели (reasoning_content у DeepSeek) не показываются."""
    if event.get("error") is not None:
        raise provider_error(event["error"])
    return _read(rust.agent_provider_text, event, True)


def finished(event: dict) -> bool:
    """Провайдер назвал причину остановки: ответ кончился, а не оборвался."""
    return bool(finish_reason(event))


def _choice(event: dict) -> dict:
    return _read(rust.agent_choice, event)


def finish_reason(event: dict) -> str | None:
    return _choice(event).get("finish_reason")
