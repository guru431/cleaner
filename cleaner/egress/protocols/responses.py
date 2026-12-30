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
    if rust is not None:
        body = rust.agent_request("responses", ctx, connection.max_tokens, dict(connection.extra_body))
        return f"{connection.base_url.rstrip('/')}/responses", {}, body
    # Системная часть — сообщением developer; ответ у провайдера не хранится (store: false).
    items = [{"role": "developer", "content": ctx.system}] if ctx.system else []
    items += [{"role": message.role, "content": message.text} for message in ctx.messages]
    body = {**connection.extra_body, "model": ctx.model, "input": items, "stream": True, "store": False}
    if "max_output_tokens" not in body:
        body["max_output_tokens"] = connection.max_tokens
    return f"{connection.base_url.rstrip('/')}/responses", {}, body


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise ProviderError("неверный формат события потока ответа")
    return value


def _objects(value: object) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ProviderError("неверный формат события потока ответа")
    return value


class TextStream:
    """Сверяет дельты с итогами частей, сообщений и ответа."""

    def __init__(self) -> None:
        self._native = rust.AgentProviderStream() if rust is not None else None
        self.parts: dict[tuple[int, int], list[str]] = {}
        self.indices: dict[str, int] = {}

    def _index(self, event: dict, item_id: str | None) -> int:
        index = event.get("output_index", self.indices.get(item_id, 0))
        if item_id:
            old = self.indices.setdefault(item_id, index)
            if old != index:
                raise ProviderError("провайдер изменил индекс сообщения")
        return index

    def _full(self, key: tuple[int, int], value: str) -> str:
        partial = "".join(self.parts.get(key, ()))
        if not isinstance(value, str) or not value.startswith(partial):
            raise ProviderError("итоговый текст провайдера расходится с потоком")
        self.parts[key] = [value]
        return value[len(partial):]

    def _item(self, index: int, item: dict) -> str:
        if item.get("type") != "message":
            return ""
        return "".join(self._full((index, number), part.get("text"))
                       for number, part in enumerate(_objects(item.get("content", [])))
                       if part.get("type") == "output_text")

    def text(self, event: dict) -> str | None:
        kind = event.get("type")
        if kind == "error":
            raise provider_error({"code": event.get("code"), "message": event.get("message")})
        if kind == "response.failed":
            raise provider_error(_object(event.get("response", {})).get("error"))
        if self._native is not None:
            try:
                return self._native.feed(event)
            except ValueError as exc:
                reason = {
                    "index": "провайдер изменил индекс сообщения",
                    "final": "итоговый текст провайдера расходится с потоком",
                    "delta": "провайдер вернул неверный фрагмент текста",
                }.get(str(exc), "неверный формат события потока ответа")
                raise ProviderError(reason) from None
        if kind in ("response.output_text.delta", "response.output_text.done", "response.content_part.done"):
            key = self._index(event, event.get("item_id")), event.get("content_index", 0)
            if kind == "response.output_text.delta":
                delta = event.get("delta")
                if not isinstance(delta, str):
                    raise ProviderError("провайдер вернул неверный фрагмент текста")
                self.parts.setdefault(key, []).append(delta)
                return delta
            if kind == "response.output_text.done":
                return self._full(key, event.get("text"))
            part = _object(event.get("part"))
            if part.get("type") == "output_text":
                return self._full(key, part.get("text"))
        if kind in ("response.output_item.added", "response.output_item.done"):
            item = _object(event.get("item"))
            return self._item(self._index(event, item.get("id")), item)
        if finished(event):
            output = _objects(_object(event.get("response", {})).get("output", []))
            return "".join(self._item(self._index({"output_index": index}, item.get("id")), item)
                           for index, item in enumerate(output))
        return None


def finished(event: dict) -> bool:
    return event.get("type") in ("response.completed", "response.incomplete")


def stopped_by_length(event: dict) -> bool:
    if event.get("type") != "response.incomplete":
        return False
    details = _object(event.get("response", {})).get("incomplete_details")
    return details is not None and _object(details).get("reason") == "max_output_tokens"
