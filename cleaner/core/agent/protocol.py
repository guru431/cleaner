"""Протокол агента в шлюзе (спецификация 2026-10-28, раздел 9): всё, что в общем пути шлюза зависит от протокола, —
обход тела, вставка служебной инструкции, пометки удержания, восстановление потока, вид событий и ошибок, списки
заголовков. AgentService зовёт объект протокола, а не знает протоколы сам."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, fields
from typing import Protocol

from cleaner.core.agent import chat, responses, walk
from cleaner.core.agent.walk import Unit
from cleaner.core.types import ChatState, Settings


class ProtocolStream(Protocol):
    """Восстановление ответа провайдера для агента. pairs — пары «блок, как агент пришлёт его в истории — блок, как его
    прислала модель» (журнал out, 7.2)."""

    pairs: list[tuple[dict, dict]]

    def feed(self, event: dict) -> list[dict]: ...

    def cut(self) -> list[dict]: ...

    def complete(self, body: dict) -> dict: ...

    def finished(self, event: dict) -> bool: ...


@dataclass(frozen=True)
class GatewayProtocol:
    name: str                               # anthropic | chat | responses — и протокол в отпечатках журнала
    provider_protocol: str                  # Provider.protocol подключения, с которым он работает
    headers: frozenset[str]                 # заголовки агента к провайдеру — по списку
    header_prefixes: tuple[str, ...]        # и по началу имени
    subscription_headers: frozenset[str]    # добавка при доступе по подписке
    passed_back: tuple[str, ...]            # заголовки провайдера агенту
    session_header: str                     # стабильная сессия агента для границы разговора; "" — её нет
    units: Callable[[dict], list[Unit]]
    first_user: Callable[[dict], object]
    structural: Callable[[dict], list[str]]
    sanitize_unit: Callable[[Unit, Callable[[str], str]], object]
    contains_media: Callable[[Unit], bool]
    is_model_block: Callable[[Unit], bool]
    model_kind: Callable[[dict], str]       # вид блока модели (text | tool_use) по узлу из pairs — для отпечатка
    rebuild: Callable[[dict, dict], dict]
    add_instruction: Callable[[dict, str], dict]        # после rebuild
    placeholder: Callable[[Unit, str], object]
    stream: Callable[[ChatState, Settings], ProtocolStream]
    sse: Callable[[dict], bytes]
    end: Callable[[], bytes]                # после последнего события
    error_event: Callable[[str], dict]
    usage: Callable[[dict], dict[str, int]]
    # Узел блока для отпечатка журнала (роль, вид, узел): одна и та же часть в разных записях агента — один отпечаток.
    ledger_node: Callable[[str, str, object], object] = walk.PROTOCOL.ledger_node

    @classmethod
    def from_native(cls, protocol) -> GatewayProtocol:
        # Именованные точки подмены нужны для независимой проверки SEC-2.
        return cls(**{field.name: getattr(protocol, field.name) for field in fields(cls)})


ANTHROPIC = GatewayProtocol.from_native(walk.PROTOCOL)
CHAT = GatewayProtocol.from_native(chat.PROTOCOL)
RESPONSES = GatewayProtocol.from_native(responses.PROTOCOL)

PROTOCOLS: dict[str, GatewayProtocol] = {p.name: p for p in (ANTHROPIC, CHAT, RESPONSES)}
