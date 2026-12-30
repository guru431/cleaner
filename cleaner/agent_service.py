"""Шлюз для агентов (спецификация 2026-10-28, раздел 8): ключ → чат шлюза → блоки по журналу отправленного или очистка →
провайдер → восстановленный поток → журнал. Всё, что зависит от протокола агента, — объект протокола
(core/agent/protocol.py); доступ — по подключению Cleaner.

Тело запроса, ответ модели, ключ подключения и ключ Cleaner не попадают ни в журнал событий, ни в сообщения об ошибках
(SEC-11, FR-11.2): туда — идентификаторы, числа и коды."""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from itertools import accumulate
from typing import Any
from weakref import WeakValueDictionary

from cleaner.clock import Clock
from cleaner.core import pipeline
from cleaner.core.agent import chat, ledger, responses, walk
from cleaner.core.agent.protocol import PROTOCOLS, GatewayProtocol, ProtocolStream
from cleaner.core.detect import dictionary
from cleaner.core.detect.base import DetectorError
from cleaner.core.restore import RestoreLimit, SecretGuard
from cleaner.core.types import ChatState, Policy, Settings
from cleaner.egress import ProviderError, cloud, forward as egress, pinned, watch
from cleaner.egress.streaming import DONE, ResponseLimit, events as sse_events
from cleaner.native import rust
from cleaner.storage.repo import API_KEY_PREFIX, LEDGER_DAYS, ApiKey, CheckpointBusy, LedgerEntry, Repository, StaleState, User

AGENT_CHAT_DAYS = 30            # текущий чат ключа сменяется новым (6.3); постоянные, а не настройки: менять их некому
AGENT_CHAT_ENTITIES = 20_000
ATTEMPTS = 3                    # повторы при правке чата в интерфейсе посреди запроса (8.7)
PRUNE_EVERY = timedelta(hours=1)
STATE_CACHE = 8                 # состояний чатов в памяти (раздел 13: загрузка 20 000 сущностей — 161 мс)
_BODY_BYTES = 32 * 1024 * 1024  # ответ без потока и ошибка провайдера
_RETRY = {"retry-after": "10"}
# Доступ по подписке (9.4): протокол и адрес закреплены в коде — ключ Cleaner, попавший к постороннему, не направит
# чужой токен на произвольный адрес. Настройки, переменной окружения и поля базы для них нет.
SUBSCRIPTIONS = {
    "claude-subscription": ("anthropic", "https://api.anthropic.com"),
    "chatgpt-subscription": ("responses", "https://chatgpt.com/backend-api/codex"),
}
# Доступ Studio (план 2026-11-22): адрес провайдера и его ключ присылает клиент в каждом запросе. На /api/v1 ключу открыты
# только создание и удаление контекстов (чатов вида client); выпускает его только администратор.
CLIENT = "client"
HOLD_TOOLS = 128                                    # X-Cleaner-Hold-Tools: имён не больше, каждое — _TOOL_NAME
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
MODELS_BYTES = 2 * 1024 * 1024                      # ответ провайдера на /models для ключа client
_UPSTREAM_REFUSED = "Cleaner: адрес провайдера должен быть публичным https-адресом"


@dataclass(frozen=True)
class AgentCall:
    key: ApiKey
    user: User
    protocol: str                       # ключ PROTOCOLS: anthropic | chat | responses
    path: str                           # путь у провайдера: /v1/messages, /chat/completions, /responses…
    query: str
    headers: Mapping[str, str] = field(repr=False)       # бывает токен подписки агента (SEC-18)
    body: dict = field(repr=False)


@dataclass(frozen=True)
class _Access:
    """Куда и с чем уходит запрос: подключение Cleaner или подписка агента."""

    id: str                             # id подключения или вид подписки
    connection: cloud.Connection
    headers: frozenset[str]             # заголовки агента к провайдеру
    target: pinned.Target | None = None             # ключ client: проверенный адрес провайдера из X-Cleaner-Upstream
    hold: frozenset[str] = frozenset()              # ключ client: X-Cleaner-Hold-Tools


@dataclass
class AgentReply:
    status: int
    headers: dict[str, str]
    body: bytes | None = None
    events: Iterator[bytes] | None = None       # готовые строки SSE «event: …\ndata: …\n\n»
    stop: Callable[[], None] | None = None      # агент ушёл: оборвать ожидание провайдера (из другого потока)
    # Закрыть поток, начат он или нет: ответ провайдера, журнал out, agent_send — один раз. Не во время чужого next.
    close: Callable[[], None] | None = None


class AgentRefused(Exception):
    """Отказ шлюза в виде ошибки протокола агента; message начинается с «Cleaner:» и не содержит данных запроса."""

    def __init__(self, status: int, kind: str, message: str, headers: dict[str, str] | None = None, *, reason: str = ""):
        super().__init__(message)
        # Копия: общий словарь (_RETRY) иначе унёс бы X-Cleaner-Request одного запроса в отказы всех следующих.
        self.status, self.kind, self.message, self.headers = status, kind, message, dict(headers or {})
        self.reason = reason            # причина в квитанции и code ошибки OpenAI


class _LayerDown(Exception):
    """Слой 5 недоступен посреди очистки: запрос не уходит, агент повторит (8.6)."""


class _Checked:
    """Слой 5, сбой которого — отказ 503, а не удержание блока: блок он не испортил, а модель недоступна."""

    def __init__(self, layer: Any):
        self.layer = layer

    def find(self, text: str, sanitized: str, state: ChatState) -> list:
        try:
            return self.layer.find(text, sanitized, state)
        except Exception as exc:
            raise _LayerDown() from exc


@dataclass
class _Prepared:
    """Итог работы под замком чата: что уходит провайдеру и что записать после."""

    secret: bytes
    settings: Settings
    state: ChatState                   # снимок: поток ответа и egress читают его вне замка
    repeated: dict[str, list[str]]      # направление → отпечатки повторённых блоков
    out: pipeline.AgentOutgoing | None = None
    new: int = 0
    withheld: Counter = field(default_factory=Counter)
    replaced: Counter = field(default_factory=Counter)
    blocks: list[dict] = field(default_factory=list)
    guard: SecretGuard | None = None    # секреты в адресах чужих узлов в аргументах ответа (настройка ключа)
    trusted: str = ""                   # очищенный текст пользователя и оператора — известные узлы SecretGuard
    unfamiliar: list[str] = field(default_factory=list)     # формы незнакомых полей и блоков: пути и type, без данных
    model_blocks: int = 0               # блоков модели в истории запроса
    model_fresh: int = 0                # из них не найдено в журнале out
    sent: dict | None = None            # ключ client: «что ушло» — роли и номера блоков квитанции (_outline)
    delivery: str = "not_sent"
    pending: list[LedgerEntry] = field(default_factory=list)
    journal_error: bool = False
    request_journal_error: bool = False
    usage: dict = field(default_factory=dict)


# Роли, текст которых дали пользователь и оператор агента (сообщения и системные инструкции): узлы в нём известны
# SecretGuard. Результаты инструментов (tool_result, function_call_output, сообщения role=tool), описания инструментов и
# текст модели — нет: их пишут внешние источники, в том числе враждебная страница.
_TRUSTED_ROLES = frozenset({"user", "system", "developer"})


def _trusted_text(proto: GatewayProtocol, body: dict) -> str:
    """Текст пользователя и оператора в очищенном теле, до добавления служебной инструкции Cleaner."""
    return "\n".join(
        unit.node["text"] for unit in proto.units(body)
        if unit.kind == "text" and unit.role in _TRUSTED_ROLES and isinstance(unit.node, dict)
        and isinstance(unit.node.get("text"), str)
    )


# Имя поля или значение type, которое можно показать в квитанции: имя протокола, а не данные пользователя.
_SHAPE_NAME = re.compile(r"[A-Za-z_$][\w.$-]{0,63}")


def _shape(unit: walk.Unit) -> str:
    """Форма незнакомого поля или блока (8.3) для квитанции: путь в теле с [] вместо номеров и значение type (у поля
    внутри блока известного вида — type блока). Имя, не похожее на имя поля протокола (ключ — значение пользователя),
    — «?»."""
    type_ = unit.node.get("type") if isinstance(unit.node, dict) else None
    if rust is not None:
        return rust.receipt_shape(unit.path, type_ if isinstance(type_, str) else None)
    path = "".join(
        "[]" if isinstance(step, int) else ("." if i else "") + (step if _SHAPE_NAME.fullmatch(step) else "?")
        for i, step in enumerate(unit.path)
    )
    return f"{path} type={type_}" if isinstance(type_, str) and _SHAPE_NAME.fullmatch(type_) else path


def _mask_crossings(texts: list[str], found: pipeline.SanitizeResult) -> Iterator[tuple[int, str]]:
    """Метка остаётся в первой части. Не затронутые границей значения обработает обычная очистка блока."""
    if rust is not None:
        parts, hits = rust.mask_crossings(texts, [(s.start, s.end, s.surrogate, s.entity_id) for s in found.spans])
        texts[:] = parts
        yield from hits
        return
    ends = list(accumulate(map(len, texts)))
    for span in reversed(found.spans):
        first = bisect_right(ends, span.start)
        last = bisect_left(ends, span.end)
        if first == last:
            continue
        left = ends[first - 1] if first else 0
        texts[first] = texts[first][:span.start - left] + span.surrogate
        for i in range(first + 1, last):
            texts[i] = ""
        texts[last] = texts[last][span.end - ends[last - 1]:]
        yield first, span.entity_id


def _snapshot(state: ChatState) -> ChatState:
    """Копирует таблицу перед очисткой новых блоков, пока ответы читают прежнюю версию чата."""
    # В режиме точных написаний Resolver отделяет затронутую сущность до первого изменения.
    entities = state.entities.copy() if state.written else {
        key: replace(e, forms=e.forms.copy(), parts=e.parts.copy(), words=e.words.copy())
        for key, e in state.entities.items()
    }
    return replace(
        state, entities=entities,
        surrogates=dict(state.surrogates), issued=dict(state.issued),
        rules=list(state.rules), key_alias=dict(state.key_alias), foreign_labels=set(state.foreign_labels),
        reserved_names=set(state.reserved_names), person_splits={k: dict(v) for k, v in state.person_splits.items()},
        counters=dict(state.counters), net6=dict(state.net6), surrogate_held=dict(state.surrogate_held),
    )


def _outline(proto: GatewayProtocol, body: dict, units: list[walk.Unit], instruction: str) -> dict:
    """«Что ушло» ключу client без копии тела в каждой квитанции (спецификация Studio 6.2 п. 11: из квитанции и журнала
    отправленного; тело несёт всю историю, и копии росли бы как квадрат числа запросов). Сообщения запроса в порядке
    ухода: роль и номера блоков квитанции с содержимым — сообщение tool целиком, текст или части content, вызовы
    инструментов ассистента и рассуждения; их вид у провайдера — запись журнала по отпечатку. Инструкция Cleaner — текстом.
    units — блоки в порядке квитанции (blocks)."""
    raw = body.get("messages")
    messages: list[dict | None] = [
        {"role": str(message.get("role", "")), "blocks": []} if isinstance(message, dict) else None
        for message in (raw if isinstance(raw, list) else ())
    ]
    _fill_outline(messages, units)
    placed = proto.add_instruction({"messages": messages}, instruction)["messages"]
    tools = body.get("tools")
    return {"messages": [message for message in placed if message is not None],
            "tools": len(tools) if isinstance(tools, list) else 0}


def _fill_outline(messages, units):
    for number, unit in enumerate(units):
        path = unit.path
        if path[0] != "messages":
            continue
        message = messages[path[1]]
        if message is None:
            continue
        if len(path) == 2 and unit.kind == "tool_result" or len(path) == 3 and path[2] == "content" and unit.kind == "text" \
                or len(path) == 4 and path[2] == "content":
            message["blocks"].append(number)
        elif unit.role == "assistant" and unit.kind == "tool_use" and path[2] == "tool_calls":
            message.setdefault("calls", []).append(number)
        elif unit.kind == "reasoning":
            message["reasoning"] = number
    for message in messages:
        if message is not None:         # части одного сообщения — по месту в content: в квитанции блоки по направлениям
            message["blocks"].sort(key=lambda number: units[number].path[3:])
            if "calls" in message:
                message["calls"].sort(key=lambda number: units[number].path[3])


def _json(node: object) -> str:
    if rust is not None:
        return rust.agent_json(node).decode("utf-8")
    return json.dumps(node, ensure_ascii=False, separators=(",", ":"))


def _digest(secret: bytes, proto: GatewayProtocol, role: str, kind: str, node: object) -> str:
    """Отпечаток блока в журнале — по узлу, сведённому протоколом (ledger_node): так его ищут и так записывают."""
    return ledger.block_digest(secret, proto.name, role, kind, proto.ledger_node(role, kind, node))


def _ms(since: float) -> int:
    """Миллисекунды от since по time.perf_counter — длительность, а не время суток (AC-5.7)."""
    return int((time.perf_counter() - since) * 1000)


GATEWAY_PROTOCOLS = frozenset(proto.provider_protocol for proto in PROTOCOLS.values())   # протоколы подключений шлюза


def gateway_access(
    repo: Repository, access: str, models: tuple[str, ...], *, admin: bool,
) -> tuple[str, tuple[str, ...]]:
    """Доступ ключа шлюза: включённое подключение с протоколом, на котором говорит шлюз, и модели из его списка, или
    подписка — только у администратора (SEC-20), модели любые (пусто — все), или client — только у администратора, без
    моделей: их выбирает клиент у провайдера из запроса. ValueError с причиной."""
    if access == CLIENT:
        if not admin:
            raise ValueError("доступ Studio (client) — только у администратора")
        if any(models):
            raise ValueError("у доступа Studio (client) модели не задаются")
        return CLIENT, ()
    if access in SUBSCRIPTIONS:
        if not admin:
            raise ValueError("доступ по подписке — только у администратора")
        return access, tuple(dict.fromkeys(model for model in models if model))
    provider = repo.provider(access)
    if provider is None or not provider.enabled:
        raise ValueError("подключение не найдено или выключено")
    if provider.protocol not in GATEWAY_PROTOCOLS:
        raise ValueError("шлюз для агентов не работает с протоколом этого подключения")
    unknown = [model for model in models if model not in provider.models]
    if unknown:
        raise ValueError("таких моделей нет в подключении")
    return f"provider:{provider.id}", tuple(dict.fromkeys(models))


class AgentService:
    def __init__(
        self, repo: Repository, engines: Any, clock: Clock, forward: Callable[..., egress.Upstream] = egress.forward,
        subscription_urls: Mapping[str, str] | None = None, reach: Callable[[str], int] = egress.reach,
        client_target: Callable[[str], pinned.Target] = pinned.public_target,
        get: Callable[..., tuple[int, dict[str, str], bytes]] = egress.get,
    ):
        self.repo = repo
        self.engines = engines          # cleaner.engines.Engines или заглушка тестов; None — без слоёв 4–5
        self.clock = clock
        self.forward = forward
        self.reach = reach              # самопроверка: доступен ли провайдер (GET без данных)
        self.client_target = client_target      # ключ client: проверка X-Cleaner-Upstream (тесты — свой резолвер)
        self.get = get                  # ключ client: /models и самопроверка по проверенному адресу
        # Только для тестов: заглушка вместо закреплённых адресов подписок.
        self.subscription_urls = {access: url for access, (_, url) in SUBSCRIPTIONS.items()} | dict(subscription_urls or {})
        self._guard = threading.Lock()
        self._locks: WeakValueDictionary[str, threading.Lock] = WeakValueDictionary()
        self._states: OrderedDict[str, tuple[int, ChatState]] = OrderedDict()
        self._active_receipts: set[tuple[str, str, str]] = set()
        repo.on_chat_deleted(self.forget_chat)
        self._pruned: datetime | None = None
        self._pruning = False

    # --- служебное ---------------------------------------------------------------

    def forget_chat(self, chat_id: str) -> None:
        self._remember(chat_id, 0, None)

    def _lock(self, name: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(name, threading.Lock())

    def receipt_pending(self, chat_id: str, request_id: str, key_id: str) -> bool:
        with self._guard:
            return (chat_id, request_id, key_id) in self._active_receipts

    def _now(self) -> datetime:
        return self.clock.now()

    def _prune(self) -> None:
        """Раз в час — разговоры без запросов LEDGER_DAYS дней и осиротевшие чаты шлюза (7.3)."""
        now = self._now()
        with self._guard:
            if self._pruning or self._pruned is not None and now - self._pruned < PRUNE_EVERY:
                return
            self._pruning = True
        try:
            self.repo.prune_agent((now - timedelta(days=LEDGER_DAYS)).isoformat(timespec="seconds"))
            with self._guard:
                self._pruned = now
        except CheckpointBusy:
            with self._guard:
                self._pruned = now - PRUNE_EVERY + timedelta(minutes=5)
            return
        finally:
            with self._guard:
                self._pruning = False

    def _load(self, chat_id: str) -> tuple[ChatState, int]:
        """Снимок текущей версии, общий для запросов без новых блоков. Вызывается под замком чата."""
        version = self.repo.chat_version(chat_id)
        with self._guard:
            cached = self._states.get(chat_id)
            if cached is not None and cached[0] == version:
                self._states.move_to_end(chat_id)
                return cached[1], version
        return self.repo.load_state(chat_id)

    def _remember(self, chat_id: str, version: int, state: ChatState | None) -> None:
        with self._guard:
            if state is None:
                self._states.pop(chat_id, None)
                return
            if state.cache_lease is None or not state.cache_lease.active:
                return
            self._states[chat_id] = (version, state)
            self._states.move_to_end(chat_id)
            while len(self._states) > STATE_CACHE:
                self._states.popitem(last=False)

    def _refuse(
        self, call: AgentCall, status: int, kind: str, message: str, reason: str, headers: dict | None = None,
        *, chat_id: str | None = None,
    ) -> AgentRefused:
        """Отказ шлюза — событие agent_refused с причиной (раздел 12): пользователь, чат, если уже известен, id ключа."""
        self.repo.audit("agent_refused", call.user.id, chat_id, key=call.key.id, reason=reason)
        return AgentRefused(status, kind, message, headers, reason=reason)

    # --- самопроверка агента ------------------------------------------------------------

    def check(
        self, key: ApiKey, user: User, family: str, *, model: str = "", tls: bool, login: bool, upstream: str = "",
        authorization: str = "",
    ) -> dict:
        """Самопроверка (маршрут …/v1/cleaner/check, раздел 14): ключ, доступ, протокол, модель, слои, TLS и доступность
        провайдера. Текста пользователя нет ни в запросе, ни в ответе: провайдеру уходит только GET по адресу подключения,
        без ключа. family — anthropic | openai (путь маршрута); ok у проверки: True, False или None — не проверить отсюда.
        Ключ client: адрес провайдера (upstream — X-Cleaner-Upstream) и GET {адрес}/models с authorization клиента —
        только если адрес прислан (login — это ключ провайдера, а не ключ Cleaner)."""
        checks: list[dict] = []

        def add(name: str, ok: bool | None, detail: str) -> None:
            checks.append({"name": name, "ok": ok, "detail": detail})

        add("key", True, "ключ действует")
        url, protocol, allowed = "", "", ()
        unrestricted = False
        if key.upstream == CLIENT:
            add("access", True, "ключ Studio: адрес и ключ провайдера — в запросе")
            add("protocol", family == "openai", "агенту — /agent/openai/v1/chat/completions")
        elif not key.upstream or key.upstream == "isolated":
            add("access", False, "у ключа нет доступа к модели — он только для /api/v1")
        elif key.upstream in SUBSCRIPTIONS:
            protocol, url = SUBSCRIPTIONS[key.upstream][0], self.subscription_urls[key.upstream]
            add("access", user.role == "admin", "подписка" if user.role == "admin" else "доступ по подписке — только у администратора")
            allowed = key.models
            unrestricted = not allowed
            add("login", True if login else None,
                "агент прислал вход подписки" if login else "вход подписки агента проверяется на первом запросе")
        else:
            kind, _, provider_id = key.upstream.partition(":")
            provider = self.repo.provider(provider_id) if kind == "provider" else None
            if provider is None or not provider.enabled:
                add("access", False, "подключение ключа удалено или выключено")
            else:
                add("access", True, "подключение Cleaner")
                protocol, url, allowed = provider.protocol, provider.base_url, provider.allowed_models(key.models)
        if protocol:
            wanted = ("anthropic",) if family == "anthropic" else ("openai", "responses")
            endpoint = {"anthropic": "/agent/anthropic", "openai": "/agent/openai/v1/chat/completions",
                        "responses": "/agent/openai/v1/responses"}[protocol]
            add("protocol", protocol in wanted, f"агенту — {endpoint}")
            if model:
                permitted = unrestricted or model in allowed
                add("model", permitted, "модель разрешена ключу" if permitted else "модель не разрешена ключу")
            elif unrestricted:
                add("model", True, "разрешены все модели")
            else:
                add("model", bool(allowed), f"разрешены: {', '.join(allowed)}" if allowed else "нет разрешённых моделей")
        layers = [name for name in ("ner", "llm") if key.layers.get(name)]
        if layers:
            try:
                if self.engines is None:
                    raise DetectorError("слоёв 4–5 в службе нет")
                for name in layers:
                    getattr(self.engines, name)()
                add("layers", True, "слои 4–5 ключа доступны")
            except DetectorError:
                add("layers", False, "включённый для ключа слой очистки недоступен — запросы получат 503")
        add("tls", True if tls else None, "соединение по TLS: сертификат службы принят" if tls else "служба работает без TLS")
        if key.upstream == CLIENT and upstream and family == "openai":
            self._check_client(add, upstream, authorization if login else "")
        if url:
            try:
                status = self.reach(url)
            except egress.ProviderTimeout:
                add("provider", False, "провайдер не ответил вовремя")
            except (ProviderError, ValueError):
                add("provider", False, "провайдер недоступен")
            else:
                add("provider", status < 500, f"провайдер ответил HTTP {status}")
        return {"ok": all(item["ok"] is not False for item in checks), "checks": checks}

    def _check_client(self, add: Callable[[str, bool | None, str], None], upstream: str, authorization: str) -> None:
        """Адрес провайдера ключа client (правила pinned.public_target) и его ответ на GET {адрес}/models. Ключ
        провайдера уходит, только если клиент его прислал: так видно, принят ли он."""
        try:
            host, _ = pinned.upstream_address(upstream)
        except ValueError:
            add("upstream", False, _UPSTREAM_REFUSED.removeprefix("Cleaner: "))
            return
        with watch.request_scope(host):
            try:
                target = self._target(upstream)
            except ValueError:
                add("upstream", False, _UPSTREAM_REFUSED.removeprefix("Cleaner: "))
                return
            add("upstream", True, "адрес провайдера публичный")
            try:
                status, _, _ = self.get(
                    f"{upstream.rstrip('/')}/models", {"authorization": authorization} if authorization else {}, target,
                    limit=MODELS_BYTES,
                )
            except egress.ProviderTimeout:
                add("provider", False, "провайдер не ответил вовремя")
            except egress.ProviderLimit:          # /models ответит 502: самопроверка не обещает обратного
                add("provider", False, f"список моделей больше {MODELS_BYTES // (1024 * 1024)} МиБ")
            except (ProviderError, ValueError):
                add("provider", False, "провайдер недоступен")
            else:
                rejected = bool(authorization) and status in (401, 403)
                if status == 404:
                    add("provider", False, "маршрута /models у провайдера нет — проверьте базовый адрес")
                else:
                    add("provider", status < 500 and not rejected,
                        "провайдер не принял ключ" if rejected else f"провайдер ответил HTTP {status}")

    @staticmethod
    def _client_scope(upstream: str) -> AbstractContextManager[None]:
        """Сторож пускает имя из X-Cleaner-Upstream и адреса из ответа DNS только в этом контексте и этом потоке: проверка
        адреса (client_target) и соединение с ним (forward, get) — внутри одного контекста."""
        return watch.request_scope(pinned.host_name(upstream))

    def _target(self, url: str) -> pinned.Target:
        """client_target внутри _client_scope; проверенный адрес — сторожу (watch.pin): соединение пускается только с
        ним и только на порт 443, и для IP в адресе, у которого нет DNS-запроса."""
        target = self.client_target(url)
        watch.pin(target.host, target.address)
        return target

    def _client_headers(self, call: AgentCall, proto: GatewayProtocol) -> _Access:
        """Ключ client (план 2026-11-22): только Chat Completions; ключ Cleaner — только X-Cleaner-Key, ключ провайдера —
        Authorization (на его месте ключ Cleaner ушёл бы провайдеру); адрес — X-Cleaner-Upstream, проверенный
        client_target после проверки контекста чата. Ключ провайдера и ключ Cleaner живут только в памяти запроса:
        ключ Cleaner — ключом подключения passthrough, он не отправляется, но вычищается из ответа провайдера."""
        if proto.name != "chat":
            raise self._refuse(
                call, 400, "invalid_request_error", "Cleaner: ключ Studio работает только с /chat/completions", "protocol",
            )
        cleaner_key = str(call.headers.get("x-cleaner-key", "")).strip()
        login = str(call.headers.get("authorization", "")).partition(" ")[2].strip()
        if not cleaner_key.startswith(API_KEY_PREFIX) or not login or login.startswith(API_KEY_PREFIX):
            raise self._refuse(
                call, 401, "authentication_error",
                "Cleaner: ключ Cleaner — в X-Cleaner-Key, ключ провайдера — в Authorization: Bearer", "client_login",
            )
        raw = str(call.headers.get("x-cleaner-hold-tools", "")).strip()
        if rust is not None:
            names = rust.agent_hold_names(raw, HOLD_TOOLS)
        else:
            names = [name.strip() for name in raw.split(",")] if raw else []
            if len(names) > HOLD_TOOLS or not all(_TOOL_NAME.fullmatch(name) for name in names):
                names = None
        if names is None:
            raise self._refuse(
                call, 400, "invalid_request_error",
                f"Cleaner: X-Cleaner-Hold-Tools — до {HOLD_TOOLS} имён инструментов через запятую", "hold_tools",
            )
        url = str(call.headers.get("x-cleaner-upstream", "")).strip()
        try:
            pinned.upstream_address(url)
        except ValueError:
            raise self._refuse(call, 400, "invalid_request_error", _UPSTREAM_REFUSED, "upstream") from None
        connection = cloud.Connection(proto.provider_protocol, url, "passthrough", cleaner_key, 0)
        return _Access(CLIENT, connection, proto.headers | {"authorization"}, hold=frozenset(names))

    def _pin_client(self, call: AgentCall, access: _Access) -> _Access:
        """Разрешить имя провайдера и закрепить адрес внутри _client_scope."""
        try:
            return replace(access, target=self._target(access.connection.base_url))
        except ValueError:
            raise self._refuse(call, 400, "invalid_request_error", _UPSTREAM_REFUSED, "upstream") from None

    def client_models(self, call: AgentCall) -> AgentReply:
        """GET /agent/openai/v1/models ключом client: {X-Cleaner-Upstream}/models с Authorization клиента, ответ
        провайдера как есть (данных пользователя в нём нет); сеть — 502/504 в форме OpenAI."""
        access = self._client_headers(call, PROTOCOLS["chat"])
        with self._client_scope(access.connection.base_url):
            access = self._pin_client(call, access)
            try:
                status, headers, body = self.get(
                    f"{access.connection.base_url.rstrip('/')}/models", {"authorization": call.headers["authorization"]},
                    access.target, limit=MODELS_BYTES,
                )
            except egress.ProviderTimeout:
                raise AgentRefused(504, "api_error", "Cleaner: провайдер не ответил вовремя", reason="provider_timeout") from None
            except egress.ProviderLimit:
                raise AgentRefused(502, "api_error", "Cleaner: список моделей провайдера больше предела",
                                   reason="models_limit") from None
            except (ProviderError, ValueError):
                raise AgentRefused(502, "api_error", "Cleaner: провайдер недоступен", reason="provider_unavailable") from None
        return AgentReply(status, headers, body=body)

    # --- запрос ------------------------------------------------------------------------

    def _subscription(self, call: AgentCall, proto: GatewayProtocol, access: str) -> _Access:
        """Подписка (9.4): роль администратора — на момент запроса (SEC-20); вход агента — его Authorization, к провайдеру
        уходит он, а не ключ подключения."""
        if call.user.role != "admin":
            raise self._refuse(
                call, 403, "permission_error", "Cleaner: доступ по подписке — только у администратора", "subscription_role",
            )
        if proto.name != SUBSCRIPTIONS[access][0]:
            raise self._refuse(call, 400, "invalid_request_error", "Cleaner: протокол агента и подписки не совпадает", "protocol")
        login = str(call.headers.get("authorization", "")).partition(" ")[2].strip()
        if not login or login.startswith(API_KEY_PREFIX):         # ключ Cleaner на месте входа ушёл бы провайдеру
            raise self._refuse(call, 401, "authentication_error", "Cleaner: агент не прислал вход подписки", "subscription_login")
        if call.key.models and call.body.get("model") not in call.key.models:
            raise self._refuse(call, 400, "invalid_request_error", "Cleaner: эта модель ключу не разрешена", "model")
        connection = cloud.Connection(proto.provider_protocol, self.subscription_urls[access], "passthrough", "", 0)
        return _Access(access, connection, proto.headers | proto.subscription_headers)

    def _access(self, call: AgentCall, proto: GatewayProtocol) -> _Access:
        upstream = call.key.upstream
        if not upstream or upstream == "isolated":
            raise self._refuse(
                call, 403, "permission_error", "Cleaner: у ключа нет доступа к модели — он только для /api/v1", "no_upstream",
            )
        if upstream in SUBSCRIPTIONS:
            return self._subscription(call, proto, upstream)
        kind, _, provider_id = upstream.partition(":")
        provider = self.repo.provider(provider_id) if kind == "provider" else None
        if provider is None or not provider.enabled:
            raise self._refuse(
                call, 400, "invalid_request_error", "Cleaner: подключение ключа удалено или выключено", "connection_gone",
            )
        model = call.body.get("model")
        allowed = provider.allowed_models(call.key.models)
        if model not in allowed:
            raise self._refuse(call, 400, "invalid_request_error", "Cleaner: эта модель ключу не разрешена", "model")
        if provider.protocol != proto.provider_protocol:
            raise self._refuse(
                call, 400, "invalid_request_error", "Cleaner: протокол агента и подключения не совпадает", "protocol",
            )
        connection = cloud.Connection(
            provider.protocol, provider.base_url, provider.auth_style, provider.api_key, provider.max_tokens,
            provider.extra_body,
        )
        return _Access(provider.id, connection, proto.headers)     # Authorization и x-api-key агента не уходят никогда

    def _layers(self, call: AgentCall) -> pipeline.Layers:
        """Слои 4 и 5 ключа (решение владельца 4): включённый, но недоступный — 503, агент повторит."""
        key = call.key
        ner = llm = None
        try:
            if key.layers.get("ner"):
                if self.engines is None:
                    raise DetectorError("слоёв 4–5 в службе нет")
                ner = self.engines.ner()
            if key.layers.get("llm"):
                if self.engines is None:
                    raise DetectorError("слоёв 4–5 в службе нет")
                llm = _Checked(self.engines.llm())
        except DetectorError:
            raise self._refuse(
                call, 503, "overloaded_error", "Cleaner: включённый для ключа слой очистки недоступен", "layer_down", _RETRY,
            ) from None
        return pipeline.Layers(ner=ner, llm=llm)

    def _chat(self, key: ApiKey, conv_id: str, session: str) -> str:
        """Чат разговора: свой, если разговор уже идёт, иначе текущий чат ключа — или новый, если текущего нет или он
        старше AGENT_CHAT_DAYS (6.3). Блокировка репозитория защищает выбор и продление разговора от фоновой уборки."""
        with self.repo.lock:
            conversation = self.repo.conversation(conv_id)
            if conversation is not None:
                self.repo.touch_conversation(conv_id, session)
                return conversation.chat_id
            current = self.repo.api_key(key.id).chat_id
            chat = self.repo.chat(current) if current else None
            fresh = chat is not None and chat.kind == "agent" and (
                self._now() - datetime.fromisoformat(chat.created_at) < timedelta(days=AGENT_CHAT_DAYS)
            )
            if not fresh:
                title = f"Агент: {key.name}, {self._now().strftime('%d.%m.%Y')}"
                current = self.repo.create_chat(key.user_id, title, kind="agent")
                self.repo.set_key_chat(key.id, current)
                self.repo.audit("agent_chat_created", key.user_id, current, key=key.id)
            conversation = self.repo.add_conversation(conv_id, current, key.id, session)
            self.repo.touch_conversation(conv_id, session)
            return conversation.chat_id

    def _require_client_chat(self, call: AgentCall, chat_id: str) -> None:
        chat = self.repo.chat(chat_id) if chat_id else None
        if chat is None or chat.user_id != call.key.user_id or chat.kind != CLIENT:
            raise self._refuse(call, 404, "not_found_error", "Cleaner: контекст Studio не найден", "chat")

    def _client_chat(self, call: AgentCall, chat_id: str, conv_id: str) -> None:
        """Контекст ключа client — чат из X-Cleaner-Chat: владельца ключа и вида client, иначе 404 (чужой и несуществующий
        не различаются). В нём один разговор шлюза; смены чата по сроку и размеру нет (спецификация Studio 6.2 п. 4)."""
        with self.repo.lock:
            self._require_client_chat(call, chat_id)  # контекст мог быть удалён, пока разрешалось имя провайдера
            if self.repo.conversation(conv_id) is None:
                self.repo.add_conversation(conv_id, chat_id, call.key.id, "")
            self.repo.touch_conversation(conv_id, "")

    def handle(self, call: AgentCall) -> AgentReply:
        started = time.perf_counter()
        def check_list(obj: dict, key: str) -> list:
            value = obj.get(key)
            if value is not None and not isinstance(value, list):
                raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный список блоков", "body")
            return value or []

        if rust is not None:
            if not rust.agent_valid_lists(call.body):
                raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный список блоков", "body")
        else:
            check_list(call.body, "tools")
            for message in check_list(call.body, "messages"):
                if isinstance(message, dict):
                    check_list(message, "tool_calls")
            if isinstance(call.body.get("input"), list):
                for item in call.body["input"]:
                    if isinstance(item, dict):
                        check_list(item, "tools")
        self._prune()
        proto = PROTOCOLS[call.protocol]
        if call.key.upstream != CLIENT:
            return self._handle(call, proto, self._access(call, proto), started)
        access = self._client_headers(call, proto)
        chat_id = str(call.headers.get("x-cleaner-chat", "")).strip()
        self._require_client_chat(call, chat_id)
        # Проверка адреса провайдера и соединение с ним — в одном контексте сторожа (watch.request_scope).
        with self._client_scope(access.connection.base_url):
            return self._handle(call, proto, self._pin_client(call, access), started, chat_id)

    def _handle(self, call: AgentCall, proto: GatewayProtocol, access: _Access, started: float, chat_id: str = "") -> AgentReply:
        client = access.id == CLIENT
        if client:
            # Разговор — по чату, а не по первому сообщению: Studio правит и сжимает историю диалога.
            conv_id = ledger.conversation_id(
                ledger.conversation_secret(self.repo.global_key), call.key.id, chat_id, session=chat_id,
            )
        else:
            if rust is not None:
                selected = rust.agent_session(proto.name, call.headers, proto.session_header)
                if selected is None:
                    raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный идентификатор разговора", "session")
                identity, legacy_safe = selected
            else:
                identity = call.headers.get("x-cleaner-conversation-id", "") or (
                    call.headers.get("thread-id", "") if proto.name == "responses" else ""
                ) or call.headers.get(proto.session_header, "")
                if not isinstance(identity, str) or len(identity) > 1024:
                    raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный идентификатор разговора", "session")
                if identity and proto.name == "anthropic":
                    identity = _json([identity, call.headers.get("x-claude-code-agent-id", ""), call.headers.get("x-claude-code-parent-agent-id", "")])
                legacy_safe = not call.headers.get("x-cleaner-conversation-id") and not (
                    proto.name == "anthropic" and call.headers.get("x-claude-code-agent-id")
                )
            conv_id = ledger.conversation_id(
                ledger.conversation_secret(self.repo.global_key), call.key.id, proto.first_user(call.body),
                session=identity, epoch=self.repo.api_key(call.key.id).agent_epoch,
            )
            # Upgrade compatibility: versions through 31.10 ignored session ids in the digest but retained the first
            # supplied id in the conversation row. Adopt that history only when its actual client id matches; a new
            # session with an identical first message must never inherit it. Explicit Cleaner ids always start a namespace.
            if identity and legacy_safe and self.repo.conversation(conv_id) is None:
                legacy_id = ledger.conversation_id(ledger.conversation_secret(self.repo.global_key), call.key.id, proto.first_user(call.body))
                legacy = self.repo.conversation(legacy_id)
                client_ids = {call.headers.get(proto.session_header, ""), call.headers.get("thread-id", "")}
                if legacy is not None and legacy.session and legacy.session in client_ids:
                    conv_id = legacy_id
            session = f"session:{conv_id[:12]}" if identity else ""
        layers = self._layers(call)
        if client:
            self._client_chat(call, chat_id, conv_id)
        else:
            chat_id = self._chat(call.key, conv_id, session)
        settings = self.repo.settings()
        prepared = None
        request_id = uuid.uuid4().hex   # id квитанции; ключу client — и заголовком ответа (X-Cleaner-Request)
        try:
            with self._lock(chat_id):
                prepared = self._prepare(call, proto, chat_id, conv_id, access, settings, layers)
            reply = self._dispatch(call, proto, chat_id, conv_id, access, prepared, started, request_id)
        except AgentRefused as exc:
            try:
                self._receipt(call, proto, chat_id, conv_id, access, prepared, started, exc.status, exc.reason or exc.kind,
                              request_id=request_id)
            except Exception:
                exc.headers.update({"x-cleaner-request": request_id, "x-cleaner-receipt": "unavailable",
                                    "x-cleaner-delivery": prepared.delivery if prepared else "not_sent"})
            if client:
                exc.headers["x-cleaner-request"] = request_id
            raise
        if client:
            reply.headers["x-cleaner-request"] = request_id
        return reply

    def _dispatch(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access,
        prepared: _Prepared, started: float, request_id: str,
    ) -> AgentReply:
        for direction, digests in prepared.repeated.items():
            if digests:
                self.repo.touch_ledger(chat_id, conv_id, direction, digests)
        if prepared.withheld:
            self.repo.audit("agent_withheld", call.user.id, chat_id, key=call.key.id, reasons=dict(prepared.withheld))
        reply = self._send(call, proto, chat_id, conv_id, access, prepared, started, request_id)
        if reply.events is None:
            try:
                self._receipt(call, proto, chat_id, conv_id, access, prepared, started, reply.status, request_id=request_id)
            except Exception:
                logging.getLogger(__name__).error("Receipt storage failed")
                reply.headers.update({"x-cleaner-request": request_id, "x-cleaner-delivery": prepared.delivery,
                                      "x-cleaner-receipt": "unavailable"})
        return reply

    def _receipt(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access,
        prepared: _Prepared | None, started: float, status: int, reason: str = "", *, request_id: str | None = None,
    ) -> None:
        """Whole-request boundary, under the chat key; credential values and arbitrary header/query values are absent.
        Ключу client — и sent (_outline), только если запрос ушёл провайдеру: для маршрута «что ушло модели»."""
        out = prepared.out if prepared else None
        delivery = prepared.delivery if prepared else "not_sent"
        extra = {"delivery": delivery}
        if prepared:
            extra.update(journal_error=prepared.journal_error, request_journal_error=prepared.request_journal_error,
                         usage=prepared.usage)
        if access.id == CLIENT and prepared and delivery != "not_sent":
            extra["sent"] = prepared.sent
        if rust is not None:
            summary = None if prepared is None else (
                prepared.new, prepared.repeated, prepared.withheld, prepared.blocks,
                prepared.guard.held if prepared.guard else 0, prepared.unfamiliar, prepared.model_blocks, prepared.model_fresh,
            )
            extra.update(rust.agent_receipt(
                (proto.name, access.id, str(call.body.get("model", ""))), (status, reason, _ms(started)), call.key.layers,
                [name for name, _ in out.headers] if out else [], bool(out and out.query),
                call.key.upstream in SUBSCRIPTIONS, summary,
            ))
            self.repo.add_agent_receipt(chat_id, conv_id, extra, request_id)
            return
        self.repo.add_agent_receipt(chat_id, conv_id, extra | {
            "protocol": proto.name, "access": access.id, "model": str(call.body.get("model", ""))[:100],
            "status": status, "reason": reason, "ms_total": _ms(started),
            "layers": [1, 2, 3] + ([4] if call.key.layers.get("ner") else []) + ([5] if call.key.layers.get("llm") else []),
            "new": prepared.new if prepared else 0,
            "repeated": sum(map(len, prepared.repeated.values())) if prepared else 0,
            "withheld": dict(prepared.withheld) if prepared else {}, "blocks": prepared.blocks if prepared else [],
            # Секреты и учётные записи, оставленные заменой в адресах чужих узлов в аргументах инструментов.
            "held_secrets": prepared.guard.held if prepared and prepared.guard else 0,
            # Новые формы запросов агента (риск 7): незнакомые поля и блоки, блоки модели вне журнала out.
            "unfamiliar": prepared.unfamiliar if prepared else [],
            "model_blocks": prepared.model_blocks if prepared else 0,
            "model_fresh": prepared.model_fresh if prepared else 0,
            "channels": ["JSON: новые значения и ключи объектов", "JSON: служебные параметры", "URL: разобранные параметры", "HTTP: разрешённые заголовки"],
            "headers": sorted(name for name, _ in out.headers) if out else [],
            "parameters": ["beta"] if out and out.query else [],
            "credential_channel": "Authorization подписки" if call.key.upstream in SUBSCRIPTIONS
            else "Authorization клиента" if access.id == CLIENT else "ключ подключения",
        }, request_id)

    def _prepare(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access, settings: Settings,
        layers: pipeline.Layers,
    ) -> _Prepared:
        """Шаги 5–7 раздела 8 под замком чата; StaleState — повтор до ATTEMPTS раз."""
        for _ in range(ATTEMPTS):
            state, version = self._load(chat_id)
            try:
                prepared, entries = self._clean(call, proto, chat_id, conv_id, access, state, settings, layers)
            except _LayerDown:
                self._remember(chat_id, version, None)
                raise self._refuse(
                    call, 503, "overloaded_error", "Cleaner: локальная модель недоступна", "layer_down", _RETRY, chat_id=chat_id,
                ) from None
            except BaseException:
                self._remember(chat_id, version, None)
                raise
            state = prepared.state
            if not entries:
                self._remember(chat_id, version, state)         # всё из журнала: состояние не менялось
                return prepared
            try:
                self.repo.commit_chat(chat_id, state, version)
                prepared.pending = entries
            except StaleState:
                self._remember(chat_id, version, None)
                continue
            self._remember(chat_id, version + 1, state)
            if len(state.entities) >= AGENT_CHAT_ENTITIES and self.repo.api_key(call.key.id).chat_id == chat_id:
                self.repo.set_key_chat(call.key.id, None)       # новые разговоры — в новый чат (6.3)
            return prepared
        raise self._refuse(
            call, 503, "overloaded_error", "Cleaner: чат шлюза меняют в интерфейсе, повторите запрос", "busy", _RETRY,
            chat_id=chat_id,
        )

    def _clean(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access, state: ChatState,
        settings: Settings, layers: pipeline.Layers,
    ) -> tuple[_Prepared, list[LedgerEntry]]:
        secret = self.repo.chat_secret(chat_id)
        from cleaner.core.agent import coverage
        try:
            coverage.validate(call.body)
        except ValueError:
            raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный cache_control", "cache_control", chat_id=chat_id) from None
        # X-Cleaner-Hold-Tools ключа client — служебная строка запроса: входит в проверку утечек (спецификация Studio 6.2 п. 6).
        structural = [*proto.structural(call.body), *sorted(access.hold)]
        # Заголовок сессии провайдера (OpenCode Go) — из отпечатка разговора; присланный агентом заменяется.
        session = cloud.session_headers(access.connection.base_url, conv_id)
        result = _Prepared(secret=secret, settings=settings, state=state, repeated={"in": [], "out": []})
        # Старые записи подтверждают проверку стыков только слоями 1–3.
        checks = [name for name in ("ner", "llm") if call.key.layers.get(name)]
        if rust is not None:
            try:
                history = rust.AgentHistory(
                    proto.name, call.body, result, checks,
                    lambda direction, keys: self.repo.ledger_wire(chat_id, conv_id, direction, keys), walk.Unit,
                )
            except ValueError as exc:
                if str(exc) not in ("invalid_attribution", "invalid_opaque_role"):
                    raise
                raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный непрозрачный блок", "opaque", chat_id=chat_id) from None
            fresh = history.fresh
        else:
            units = proto.units(call.body)
            digests: dict[walk.Path, str] = {}
            # Записи до сведения узлов (ledger_node) — под прежним отпечатком: разговор, начатый до него, повторяется дословно.
            legacy: dict[walk.Path, str] = {}
            for unit in units:
                node = proto.ledger_node(unit.role, unit.kind, unit.node)
                if unit.keyed:
                    # A legacy digest cannot attest to the name. Recheck once, then freeze the complete pair.
                    digests[unit.path] = ledger.block_digest(secret, proto.name, unit.role, "field", [unit.path[-1], node])
                    continue
                digests[unit.path] = ledger.block_digest(secret, proto.name, unit.role, unit.kind, node)
                if node is not unit.node:
                    legacy[unit.path] = ledger.block_digest(secret, proto.name, unit.role, unit.kind, unit.node)
            groups: dict[str, list[walk.Unit]] = {"in": [], "out": []}
            runs = list(walk.adjacent_user_text(units))
            for run in runs:
                # A fragment checked alone cannot attest to the same fragment with different neighbours.
                context = ledger.block_digest(secret, proto.name, "user", "parts", checks + [digests[u.path] for u in run])
                for index, unit in enumerate(run):
                    digests[unit.path] = ledger.block_digest(secret, proto.name, "user", "part", [context, index])
            for unit in units:
                try:
                    coverage.validate_opaque(unit)
                except ValueError:
                    raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный непрозрачный блок", "opaque", chat_id=chat_id) from None
                groups["out" if proto.is_model_block(unit) or unit.kind == "opaque" and unit.role == "assistant" else "in"].append(unit)
            known = {
                direction: self.repo.ledger_wire(
                    chat_id, conv_id, direction, [digests[u.path] for u in group] + [legacy[u.path] for u in group if u.path in legacy],
                )
                for direction, group in groups.items()
            }
            repeated: dict[walk.Path, object] = {}
            matched: dict[walk.Path, str] = {}
            fresh: list[tuple[str, walk.Unit]] = []
            for direction, group in groups.items():
                for unit in group:
                    digest = digests[unit.path]
                    wire = known[direction].get(digest)
                    if wire is None and unit.path in legacy:
                        digest = legacy[unit.path]
                        wire = known[direction].get(digest)
                    if wire is not None:
                        repeated[unit.path] = json.loads(wire)
                        matched[unit.path] = digest
                        result.repeated[direction].append(digest)
                    else:
                        fresh.append((direction, unit))
            adjacent = [run for run in runs if any(u.path not in repeated for u in run)]
        if fresh:
            state = result.state = _snapshot(state)
        instruction = pipeline.system_prompt(state.label_style)
        trust = call.key.hold_secrets or access.id == CLIENT
        # Блоки очищаются по одному: значение, найденное в позднем блоке (учётная запись из пути профиля в описании
        # инструмента), в раннем осталось бы открытым, и проверка отказывала бы запросу при каждом повторе агента.
        # Второй проход очищает новые блоки с уже полным состоянием чата.
        for _ in range(2):
            if rust is not None:
                replaced, checked, entries = history.rewrite(
                    result, conv_id, structural,
                    lambda unit, direction: self._new(proto, unit, direction, state, settings, layers),
                    lambda text: pipeline.sanitize(state, text, settings, layers),
                    lambda unit: proto.placeholder(unit, ledger.REASONS["failed"]), _LayerDown, LedgerEntry,
                )
                body, frozen, result.trusted = history.envelope(proto.rebuild(call.body, replaced), instruction, trust)
            else:
                replaced, checked, entries = dict(repeated), list(structural), []
                result.new, result.replaced, result.withheld = 0, Counter(), Counter()
                parts, crossing_counts = {}, {}
                failed_parts = set()
                for run in adjacent:
                    texts = [u.node["text"] for u in run]
                    try:
                        found = pipeline.sanitize(state, "".join(texts), settings, layers)
                    except _LayerDown:
                        raise
                    except Exception:
                        # Отдельная проверка не исключает утечку на стыке. Удерживаем всю группу.
                        failed_parts.update(u.path for u in run)
                        continue
                    if not found.spans:
                        continue
                    for i, identifier in _mask_crossings(texts, found):
                        crossing_counts[run[i].path] = state.entities[identifier].type.value
                    for u, text in zip(run, texts):
                        if text != u.node["text"]:
                            parts[u.path] = dict(u.node, text=text)
                for direction, unit in fresh:
                    candidate = replace(unit, node=parts[unit.path]) if unit.path in parts else unit
                    node, withheld, counts = self._new(proto, candidate, direction, state, settings, layers)
                    if unit.path in failed_parts and not withheld:
                        node, withheld, counts = proto.placeholder(unit, ledger.REASONS["failed"]), "failed", {}
                    if not withheld and unit.path in crossing_counts:
                        kind = crossing_counts[unit.path]
                        counts[kind] = counts.get(kind, 0) + 1
                    replaced[unit.path] = node
                    # Opaque Responses items may contain a separately cleaned summary. Inspect their final
                    # rebuilt representation in coverage.checked, after all child replacements are applied.
                    if unit.kind != "opaque":
                        checked += walk.checked_strings(unit.kind, node)
                    # The unfamiliar envelope name is outside unit.node. Check it for new units, while a frozen
                    # unit (including its original field name) retains the conversation's existing exception.
                    if unit.keyed:
                        checked.append(unit.path[-1])
                    entries.append(LedgerEntry(
                        conv_id, direction, digests[unit.path], _json(unit.node), _json(node), withheld, counts,
                    ))
                    result.new += 1
                    result.replaced.update(counts)
                    if withheld:
                        result.withheld[withheld] += 1
                for run in adjacent:
                    checked.append("".join(replaced[u.path]["text"] for u in run))
                body = proto.rebuild(call.body, replaced)
                if trust:
                    result.trusted = _trusted_text(proto, body)
                frozen = [coverage.identity(unit) for unit in proto.units(body) if unit.path in repeated]
                string_input_repeated = proto.name == "responses" and ("input",) in repeated and isinstance(body.get("input"), str)
                body = proto.add_instruction(body, instruction)
                for unit in proto.units(body):
                    if (unit.kind == "text" and unit.role in ("system", "developer")
                            and isinstance(unit.node, dict) and set(unit.node) == {"type", "text"}
                            and unit.node["type"] in ("text", "input_text") and unit.node["text"] is instruction):
                        frozen.append(coverage.identity(unit))
                    elif proto.name == "anthropic" and unit.path == ("system",) and unit.path in repeated:
                        frozen.append(coverage.identity(unit))
                    elif string_input_repeated and unit.path == responses.WRAPPED_INPUT:
                        frozen.append(coverage.identity(unit))
            try:
                out, leaks = pipeline.build_agent_outgoing(
                    state, settings, chat_id=chat_id, provider_id=access.id, path=call.path, query=call.query,
                    headers={**call.headers, **session}, allowed=access.headers | session.keys(), prefixes=proto.header_prefixes,
                    body=body, checked=checked, protocol=proto.name, frozen=tuple(frozen),
                )
            except ValueError:
                raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неподдерживаемые параметры URL", "query", chat_id=chat_id) from None
            if not leaks:
                break
        if leaks:
            in_service = bool(pipeline.checked_leaks(structural, state, settings))
            reason = "leak_structural" if in_service else "leak"
            self.repo.audit("agent_refused", call.user.id, chat_id, key=call.key.id, reason=reason, count=len(leaks))
            where = "в служебном поле запроса (имя инструмента, metadata, модель)" if in_service else "в исходящем тексте"
            raise AgentRefused(
                400, "invalid_request_error",
                f"Cleaner: {where} найдено известное значение ({len(leaks)}), запрос не отправлен",
                reason=reason,
            )
        result.out = out
        if rust is not None:
            if access.id == CLIENT:
                result.sent = history.outline(call.body, instruction)
            return result, entries
        result.unfamiliar = sorted({_shape(unit) for unit in units if unit.kind == "other"} | {
            _shape(replace(unit, path=(*unit.path, *extra))) for unit in units for extra in walk.extra_paths(unit, proto.name)
        })
        result.model_blocks = len(groups["out"])
        result.model_fresh = sum(1 for direction, _ in fresh if direction == "out")
        held = {entry.digest for entry in entries if entry.withheld}
        order = [(direction, unit) for direction, group in groups.items() for unit in group]
        result.blocks = [
            {"direction": direction, "digest": matched.get(unit.path, digests[unit.path]), "kind": unit.kind,
             "status": "повторён" if unit.path in repeated else "удержан" if digests[unit.path] in held else "новый"}
            for direction, unit in order
        ]
        if access.id == CLIENT:
            result.sent = _outline(proto, call.body, [unit for _, unit in order], instruction)
        return result, entries

    def _new(
        self, proto: GatewayProtocol, unit: walk.Unit, direction: str, state: ChatState, settings: Settings,
        layers: pipeline.Layers,
    ) -> tuple[object, str, dict[str, int]]:
        """Новый блок: очищенный узел, причина удержания ("" — нет) и замены по типам. Блок агента — слоями ключа; блок
        модели, которого нет в журнале, — слоями 1–3. Известных значений и словаря ему мало: агент держит его с
        оригиналами, которые восстановление вывело само (FR-7.6: адрес в фиктивной подсети, имя в фиктивном домене), —
        сущностями чата они не стали, а после истечения журнала или «Начать заново» и чат новый. Слои 4–5 не нужны:
        это текст модели, а не пользователя, и ждать локальную модель на каждом сжатии истории агента незачем.
        Неподписанные рассуждения агент получает как пришли, без восстановления (7.2.3): выведенных оригиналов в них
        нет — по-прежнему известные значения и словарь."""
        detectors = (dictionary,) if unit.kind == "reasoning" else pipeline.DETECTORS
        if rust is not None:
            def sanitize(text):
                return pipeline.sanitize(state, text, settings, layers)

            def model(text):
                return pipeline.sanitize(state, text, settings, detectors=detectors)

            return rust.agent_new(
                proto, unit, state, settings.policies if direction == "in" else None, Policy.BLOCK,
                model if direction == "out" else sanitize, sanitize, ledger.REASONS, _LayerDown,
            )
        if unit.kind == "media":
            return proto.placeholder(unit, ledger.REASONS["media"]), "media", {}
        nested = False
        if unit.kind not in ("opaque", "reasoning"):
            # Изображение или файл глубже известных мест (блок незнакомого вида, computer_call_output) — тоже пометкой.
            node, nested = walk.hold_media(unit.node, "input_text" if proto.name == "responses" else "text")
            if nested:
                unit = replace(unit, node=node)
        blocked: list[str] = []
        collided = False
        counts: Counter = Counter()

        def clean(text: str) -> str:
            nonlocal collided
            if direction == "out":
                found = pipeline.sanitize(state, text, settings, detectors=detectors)
            else:
                found = pipeline.sanitize(state, text, settings, layers)
                # Замена сущности с «блокировать», вставленная агентом, держит блок, как оригинал (FR-4.2).
                blocked.extend(
                    type_.value for notice in found.blocked_surrogates for type_ in notice.held
                    if settings.policies.get(type_) is Policy.BLOCK
                )
                # Подмена частного или локального адреса канала в блоке агента: агент получает восстановленные адреса, и такая «подмена» —
                # скорее настоящий адрес другого узла, совпавший с ней (6.2): ушёл бы открытым, а ответ о нём
                # восстановился бы в чужой узел. Блок держится (7.4).
                collided = collided or any(notice.code == "surrogate_private_ip" for notice in found.notices)
            blocked.extend(state.entities[span.entity_id].type.value for span in found.blocked)
            counts.update(state.entities[span.entity_id].type.value for span in found.spans)
            return found.sanitized

        try:
            if unit.kind == "tool_result":
                field = "output" if proto.name == "responses" else "content"
                parts = unit.node.get(field)
                if isinstance(parts, list):
                    parts = parts.copy()
                    for start, texts in walk.text_runs(parts):
                        found = pipeline.sanitize(state, "".join(texts), settings, layers)
                        for _, identifier in _mask_crossings(texts, found):
                            counts[state.entities[identifier].type.value] += 1
                        for index, text in enumerate(texts, start):
                            if text != parts[index]["text"]:
                                parts[index] = dict(parts[index], text=text)
                    unit = replace(unit, node={**unit.node, field: parts})
            node = proto.sanitize_unit(unit, clean)
        except _LayerDown:
            raise
        except Exception:
            return proto.placeholder(unit, ledger.REASONS["failed"]), "failed", {}
        if blocked:
            return proto.placeholder(unit, ledger.REASONS["blocked"].format(type=blocked[0])), "blocked", {}
        if collided:
            return proto.placeholder(unit, ledger.REASONS["address"]), "address", {}
        if nested or proto.contains_media(unit):
            return node, "media", dict(counts)
        return node, "", dict(counts)

    # --- отправка и ответ ---------------------------------------------------------------

    def _remember_sent(self, prepared: _Prepared, chat_id: str) -> None:
        if not prepared.pending:
            return
        try:
            ignored = self.repo.add_ledger(chat_id, prepared.pending) or ()
            if rust is not None:
                versions = rust.agent_versions(prepared.secret, ignored, replace)
            else:
                versions = {}
                for entry in ignored:
                    digest = ledger.block_digest(prepared.secret, "receipt", entry.direction, "wire", [entry.digest, entry.wire])
                    versions[entry.direction, entry.digest] = replace(entry, digest=digest)
            if versions:
                self.repo.add_ledger(chat_id, versions.values())
                if rust is not None:
                    rust.agent_bind_versions(versions, prepared.blocks)
                else:
                    for block in prepared.blocks:
                        if block["status"] != "повторён" and (entry := versions.get((block["direction"], block["digest"]))):
                            block["digest"] = entry.digest
            prepared.pending.clear()
        except Exception as exc:
            prepared.journal_error = True
            prepared.request_journal_error = True
            logging.getLogger(__name__).error("Agent request ledger failed: kind=%s", type(exc).__name__)

    def _send(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access, prepared: _Prepared,
        started: float, request_id: str,
    ) -> AgentReply:
        connection = access.connection
        if rust is not None:
            audit = rust.agent_send_audit(
                (call.key.id, access.id, str(call.body.get("model", ""))), prepared.new, prepared.repeated,
                prepared.withheld, prepared.replaced, _ms(started),
            )
        else:
            audit = {
                "key": call.key.id, "access": access.id, "model": str(call.body.get("model", ""))[:100], "blocks_new": prepared.new,
                "blocks_repeated": sum(len(d) for d in prepared.repeated.values()), "withheld": sum(prepared.withheld.values()),
                "replaced": dict(prepared.replaced), "ms_prepare": _ms(started),
            }
        sent = time.perf_counter()
        try:
            pinned_to = {"target": access.target} if access.target is not None else {}     # ключ client
            upstream = self.forward(prepared.out, connection, prepared.state, prepared.settings, passed=proto.passed_back,
                                    **pinned_to)
            prepared.delivery = "responded"
            self._remember_sent(prepared, chat_id)
            audit["ms_upstream"] = _ms(sent)
            passthrough = upstream.status >= 300 or call.path.endswith("/count_tokens")
            raw = None
            if passthrough or not call.body.get("stream"):
                try:
                    raw = upstream.read(_BODY_BYTES, strict=upstream.status < 300)
                finally:
                    upstream.close()
        except cloud.LeakDetected as exc:
            self.repo.audit("agent_refused", call.user.id, chat_id, key=call.key.id, reason="leak_egress", count=exc.count)
            raise AgentRefused(
                400, "invalid_request_error",
                f"Cleaner: в исходящем тексте найдено известное значение ({exc.count}), запрос не отправлен",
                reason="leak_egress",
            ) from None
        except egress.ProviderLimit:
            self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=502, reason="response_limit")
            raise self._refuse(call, 502, "api_error", "Cleaner: превышен предел размера ответа провайдера",
                               "response_limit", chat_id=chat_id) from None
        except egress.ProviderTimeout as exc:
            if prepared.delivery == "not_sent":
                prepared.delivery = exc.delivery
            if prepared.delivery != "not_sent":
                self._remember_sent(prepared, chat_id)
            audit["ms_upstream"] = _ms(sent)
            self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=504)
            raise AgentRefused(504, "api_error", "Cleaner: провайдер не ответил вовремя", reason="provider_timeout") from None
        except (ProviderError, ValueError) as exc:
            if isinstance(exc, ProviderError) and prepared.delivery == "not_sent":
                prepared.delivery = exc.delivery
            if prepared.delivery != "not_sent":
                self._remember_sent(prepared, chat_id)
            audit["ms_upstream"] = _ms(sent)
            self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=502)
            raise AgentRefused(502, "api_error", "Cleaner: провайдер недоступен", reason="provider_unavailable") from None
        if passthrough:
            self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=upstream.status)
            return AgentReply(upstream.status, dict(upstream.headers), body=raw)
        try:
            stream = proto.stream(prepared.state, prepared.settings)
            if rust is not None and isinstance(stream, chat.ChatStream):
                stream.expected_choices, names = rust.agent_chat_options(call.body)
                stream.tool_names = frozenset(names)
            elif isinstance(stream, chat.ChatStream):
                n = call.body.get("n")
                if type(n) is int and n > 0:
                    stream.expected_choices = n
                stream.tool_names = frozenset(
                    unit.node["function"]["name"] for unit in proto.units(call.body)
                    if unit.kind == "tool_def" and isinstance(unit.node, dict)
                    and isinstance(unit.node.get("function"), dict) and isinstance(unit.node["function"].get("name"), str)
                )
            if access.id == CLIENT:
                # Studio (спецификация Studio 6.2 п. 5–6): веб-инструменты получают аргументы с заменами, текст — браузеру.
                stream.hold, stream.links = access.hold, True
            if call.key.hold_secrets or access.id == CLIENT:
                stream.budget.guard = prepared.guard = SecretGuard(prepared.trusted)
        except BaseException:
            if raw is None:
                upstream.close()
            raise
        if raw is not None:
            try:
                reply = json.loads(raw)
                message = stream.complete(reply)
            except RestoreLimit:
                self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=502, reason="response_limit")
                raise self._refuse(call, 502, "api_error", "Cleaner: превышен предел размера восстановленного ответа",
                                   "response_limit", chat_id=chat_id) from None
            except (ValueError, AttributeError, TypeError, KeyError):
                self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=502)
                raise AgentRefused(502, "api_error", "Cleaner: провайдер прислал не JSON",
                                   reason="provider_response") from None
            prepared.usage = proto.usage(reply)
            try:
                self._record(proto, chat_id, conv_id, prepared, stream)
            except Exception as exc:
                prepared.journal_error = True
                logging.getLogger(__name__).error("Agent response ledger failed: kind=%s", type(exc).__name__)
            try:
                self.repo.audit("agent_send", call.user.id, chat_id, **audit, status=upstream.status, usage=prepared.usage)
                self._restored(call, chat_id, audit["model"], access, prepared, stream)
            except Exception as exc:
                prepared.journal_error = True
                logging.getLogger(__name__).error("Agent response audit failed: kind=%s", type(exc).__name__)
            if rust is not None:
                headers = rust.agent_reply_headers(upstream.headers, False, prepared.journal_error)
                return AgentReply(upstream.status, headers, body=rust.agent_json(message))
            headers = dict(upstream.headers, **{"content-type": "application/json"})
            if prepared.journal_error:
                headers["x-cleaner-journal"] = "unavailable"
            return AgentReply(upstream.status, headers, body=_json(message).encode("utf-8"))
        if rust is not None:
            headers = rust.agent_reply_headers(upstream.headers, True, prepared.journal_error)
        else:
            headers = {"content-type": "text/event-stream", "cache-control": "no-cache"}
            headers.update((name, value) for name, value in upstream.headers.items() if name not in ("content-type", "retry-after"))
            if prepared.journal_error:
                headers["x-cleaner-journal"] = "unavailable"
        active = (chat_id, request_id, call.key.id)
        with self._guard:
            self._active_receipts.add(active)
        once = threading.Lock()         # не отпускается: конец ответа — один раз, из какого бы потока его ни позвали

        def end(finished: bool, usage: dict[str, int]) -> None:
            nonlocal upstream, prepared, stream, call
            if not once.acquire(blocking=False):
                return

            def attempt(stage: str, action: Callable[[], None]) -> bool:
                try:
                    action()
                    return True
                except Exception as exc:
                    # Exception messages/tracebacks may contain provider or request data (SEC-11).
                    logging.getLogger(__name__).error("Agent finalization failed: stage=%s kind=%s", stage, type(exc).__name__)
                    return False

            try:
                attempt("close", upstream.close)
                recorded = attempt("ledger", lambda: self._record(proto, chat_id, conv_id, prepared, stream))
                reason = "" if finished else getattr(stream, "failure_reason", "stream_interrupted")
                prepared.usage = usage
                prepared.journal_error |= not recorded
                if not recorded:
                    reason = "stream_record_failed"
                audited = attempt("audit", lambda: self.repo.audit(
                    "agent_send", call.user.id, chat_id, **audit, status=502 if reason else 200,
                    finished=not reason, usage=usage, **({"reason": reason} if reason else {}),
                ))
                if not audited:
                    reason = "stream_record_failed"
                attempt("receipt", lambda: self._receipt(
                    call, proto, chat_id, conv_id, access, prepared, started, 502 if reason else 200, reason,
                    request_id=request_id,
                ))
                attempt("restore", lambda: self._restored(call, chat_id, audit["model"], access, prepared, stream))
            finally:
                with self._guard:
                    self._active_receipts.discard(active)
                # close живёт до уничтожения HTTP-ответа: после записи он не должен держать тело запроса и снимок
                # из 20 000 сущностей (и заставлять GC обходить их на следующих запросах).
                del upstream, prepared, stream, call

        events = self._events(proto, upstream, stream, end)

        def close() -> None:
            # Начатый генератор кончается своим finally; не начатый его не выполнит — тогда конец здесь (агент ушёл
            # раньше первого чтения), иначе соединение пула и вход агента остались бы заняты навсегда.
            events.close()
            end(False, {})

        return AgentReply(200, headers, events=events, stop=upstream.abort, close=close)

    def _restored(
        self, call: AgentCall, chat_id: str, model: str, access: _Access, prepared: _Prepared, stream: ProtocolStream,
    ) -> None:
        """Событие restore ответа шлюза — одно на ответ, для отчёта «Сохранность меток» (/settings/labels, FR-11.4):
        счётчики восстановления текста модели (RestorationBudget.counters), подключение или вид подписки, модель из
        запроса, вид метки чата, source="agent". Оборванный поток и отказ провайдера посреди потока — по уже
        восстановленному тексту: метки в нём модель уже записала, как в неполном ответе чата. Ответ без текста (только
        вызовы инструментов) и отказ провайдера до ответа события не дают."""
        counters = stream.budget.counters()
        if counters is None:
            return
        self.repo.audit(
            "restore", call.user.id, chat_id, **counters, provider=access.id, model=model,
            label_style=prepared.state.label_style, source="agent",
        )

    def _record(
        self, proto: GatewayProtocol, chat_id: str, conv_id: str, prepared: _Prepared, stream: ProtocolStream,
    ) -> None:
        """Пары «отдано агенту — пришло от модели» — журнал out (7.2.2), своей транзакцией."""
        if rust is not None:
            entries = rust.agent_record(proto, stream.pairs, prepared.secret, conv_id, LedgerEntry)
        else:
            entries = [
                LedgerEntry(
                    conv_id, "out",
                    _digest(prepared.secret, proto, "assistant", proto.model_kind(local), local),
                    _json(local), _json(wire),
                )
                for local, wire in stream.pairs
            ]
        if entries:
            self.repo.add_ledger(chat_id, entries)

    @staticmethod
    def _events(
        proto: GatewayProtocol, upstream: egress.Upstream, stream: ProtocolStream, end: Callable[[bool, dict], None],
    ) -> Iterator[bytes]:
        """События агенту по мере прихода; обрыв — уже восстановленная часть и событие error (раздел 12). usage —
        последние числа провайдера по каждому имени: у Anthropic message_delta несёт нарастающий итог."""
        if rust is not None:
            frames = rust.AgentFrames(proto.name, stream)
            try:
                try:
                    for event in sse_events(upstream.lines()):
                        frames.feed(None if event is DONE else event)
                        yield from frames
                        if frames.stop:
                            break
                except (RestoreLimit, ResponseLimit, egress.ProviderLimit):
                    raise
                except (ProviderError, ValueError, AttributeError, KeyError, TypeError, IndexError):
                    frames.interrupt()
                frames.finish()
            except (RestoreLimit, ResponseLimit, egress.ProviderLimit):
                frames.limit()
            finally:
                end(frames.success, frames.usage)
            yield from frames.tail()
            return
        finished = done = failed = error_sent = False
        limited = False
        tail: list[dict] = []
        usage: dict[str, int] = {}
        try:
            try:
                for event in sse_events(upstream.lines()):
                    if event is DONE:
                        done = isinstance(stream, chat.ChatStream) and stream.all_choices()
                        break
                    if event.get("type") in ("error", "response.failed") or event.get("error") is not None:
                        failed = True
                        stream.failure_reason = "provider_stream_error"
                    usage.update(proto.usage(event))
                    outgoing = stream.feed(event)
                    for index, out in enumerate(outgoing, 1):
                        frame = proto.sse(out)
                        if index == len(outgoing):
                            finished = stream.finished(event)
                            error_sent = failed
                        yield frame
                    if failed or (finished and not isinstance(stream, chat.ChatStream)):
                        break
            except (RestoreLimit, ResponseLimit, egress.ProviderLimit):
                raise
            except (ProviderError, ValueError, AttributeError, KeyError, TypeError, IndexError):
                finished = False
            if done and not failed and isinstance(stream, chat.ChatStream):
                tail = stream.finish()
            elif not finished and not error_sent:
                tail = stream.cut()
        except (RestoreLimit, ResponseLimit, egress.ProviderLimit):
            limited = True
            finished = done = False
            stream.failure_reason = "response_limit"
        finally:
            end((finished or done) and not failed, usage)
        if limited:
            yield proto.sse(proto.error_event("Cleaner: превышен предел размера ответа или аргументов инструмента"))
            return
        for out in tail:
            yield proto.sse(out)
        if (finished or done) and not failed:
            if end := proto.end():
                yield end
            return
        if not error_sent:
            yield proto.sse(proto.error_event("Cleaner: поток ответа провайдера оборвался"))
