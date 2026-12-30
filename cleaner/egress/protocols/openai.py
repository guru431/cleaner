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
    if rust is not None:
        body = rust.agent_request("chat", ctx, connection.max_tokens, dict(connection.extra_body))
        return f"{connection.base_url.rstrip('/')}/chat/completions", {}, body
    messages = [{"role": "system", "content": ctx.system}] if ctx.system else []
    messages += [{"role": message.role, "content": message.text} for message in ctx.messages]
    body = {**connection.extra_body, "model": ctx.model, "messages": messages, "stream": True}
    # Рассуждающие модели OpenAI отвергают max_tokens и ждут max_completion_tokens: если он (или max_tokens) задан в
    # дополнительных параметрах подключения, предел подключения не дописывается.
    if "max_completion_tokens" not in body and "max_tokens" not in body:
        body["max_tokens"] = connection.max_tokens
    return f"{connection.base_url.rstrip('/')}/chat/completions", {}, body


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
    if rust is not None:
        return _read(rust.agent_provider_text, event, True)
    choice = _choice(event)
    delta = choice.get("delta")
    if delta is None:
        return None
    if not isinstance(delta, dict):
        raise ProviderError("провайдер вернул неверный фрагмент текста")
    content = delta.get("content")
    return content if isinstance(content, str) and content else None


def finished(event: dict) -> bool:
    """Провайдер назвал причину остановки: ответ кончился, а не оборвался."""
    return bool(finish_reason(event))


def _choice(event: dict) -> dict:
    if rust is not None:
        return _read(rust.agent_choice, event)
    choices = event.get("choices")
    if choices is None or choices == []:
        return {}
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise ProviderError("провайдер вернул неверное число вариантов ответа")
    choice = choices[0]
    if type(choice.get("index", 0)) is not int or choice.get("index", 0) != 0:
        raise ProviderError("провайдер вернул неожиданный индекс варианта ответа")
    return choice


def finish_reason(event: dict) -> str | None:
    return _choice(event).get("finish_reason")


def stopped_by_length(event: dict) -> bool:
    return finish_reason(event) == "length"
