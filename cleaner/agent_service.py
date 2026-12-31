"""Шлюз для агентов (спецификация 2026-10-28, раздел 8): ключ → чат шлюза → блоки по журналу отправленного или очистка →
провайдер → восстановленный поток → журнал. Всё, что зависит от протокола агента, — объект протокола
(core/agent/protocol.py); доступ — по подключению Cleaner.

Тело запроса, ответ модели, ключ подключения и ключ Cleaner не попадают ни в журнал событий, ни в сообщения об ошибках
(SEC-11, FR-11.2): туда — идентификаторы, числа и коды."""
from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any
from weakref import WeakValueDictionary

from cleaner.clock import Clock
from cleaner.core import pipeline
from cleaner.core.agent import chat, ledger, walk
from cleaner.core.agent.protocol import PROTOCOLS, GatewayProtocol, ProtocolStream
from cleaner.core.detect import dictionary
from cleaner.core.detect.base import DetectorError
from cleaner.core.restore import RestoreLimit, SecretGuard
from cleaner.core.types import ChatState, Policy, Settings
from cleaner.egress import ProviderError, cloud, forward as egress, pinned, watch
from cleaner.egress.streaming import DONE, ResponseLimit, events as sse_events
from cleaner.native import rust
from cleaner.storage.repo import API_KEY_PREFIX as API_KEY_PREFIX
from cleaner.storage.repo import LEDGER_DAYS, ApiKey, CheckpointBusy, LedgerEntry, Repository, StaleState, User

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
    sent: dict | None = None            # ключ client: «что ушло» — роли и номера блоков квитанции
    delivery: str = "not_sent"
    pending: list[LedgerEntry] = field(default_factory=list)
    journal_error: bool = False
    request_journal_error: bool = False
    usage: dict = field(default_factory=dict)


# Роли, текст которых дали пользователь и оператор агента (сообщения и системные инструкции): узлы в нём известны
# SecretGuard. Результаты инструментов (tool_result, function_call_output, сообщения role=tool), описания инструментов и
# текст модели — нет: их пишут внешние источники, в том числе враждебная страница.
def _trusted_text(proto: GatewayProtocol, body: dict) -> str:
    """Текст пользователя и оператора в очищенном теле, до добавления служебной инструкции Cleaner."""
    return rust.agent_trusted_text(proto.name, body)


# Имя поля или значение type, которое можно показать в квитанции: имя протокола, а не данные пользователя.
_SHAPE_NAME = re.compile(r"[A-Za-z_$][\w.$-]{0,63}")


def _snapshot(state: ChatState) -> ChatState:
    """Копирует таблицу перед очисткой новых блоков, пока ответы читают прежнюю версию чата."""
    return rust.agent_snapshot(state, replace)


def _json(node: object) -> str:
    return rust.agent_json(node).decode("utf-8")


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
    return rust.agent_key_access(repo, access, models, admin)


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
        self._states = rust.AgentStateCache()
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
            cached = self._states.lookup(chat_id, version)
            if cached is not None:
                return cached, version
        return self.repo.load_state(chat_id)

    def _remember(self, chat_id: str, version: int, state: ChatState | None) -> None:
        with self._guard:
            self._states.remember(chat_id, version, state, STATE_CACHE)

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
        checks, url = rust.agent_check_plan(self, key, user, family, model, login)
        try:
            layers = True if rust.agent_layers(self.engines, key) is not None else None
        except DetectorError:
            layers = False
        client = key.upstream == CLIENT and family == "openai"
        outcome = None
        try:
            if client and upstream:
                outcome = self._check_client(upstream, authorization if login else "")
            elif url:
                outcome = self.reach(url)
        except egress.ProviderTimeout:
            outcome = "timeout"
        except egress.ProviderLimit:
            outcome = "limit"
        except (ProviderError, ValueError):
            outcome = "unavailable"
        return rust.agent_check_result(checks, layers, tls, client, login and bool(authorization), outcome, MODELS_BYTES)

    def _check_client(self, upstream: str, authorization: str) -> int | str:
        """GET /models с ключом клиента — только внутри проверки и закрепления адреса провайдера."""
        try:
            host, _ = pinned.upstream_address(upstream)
        except ValueError:
            return "refused"
        with watch.request_scope(host):
            try:
                target = self._target(upstream)
            except ValueError:
                return "refused"
            status, _, _ = self.get(
                f"{upstream.rstrip('/')}/models", {"authorization": authorization} if authorization else {}, target,
                limit=MODELS_BYTES,
            )
            return status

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
        access = rust.agent_access(self, call, proto)
        try:
            pinned.upstream_address(access.connection.base_url)
        except ValueError:
            raise self._refuse(call, 400, "invalid_request_error", _UPSTREAM_REFUSED, "upstream") from None
        return access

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

    def _layers(self, call: AgentCall) -> pipeline.Layers:
        """Слои 4 и 5 ключа (решение владельца 4): включённый, но недоступный — 503, агент повторит."""
        try:
            return rust.agent_layers(self.engines, call.key) or pipeline.Layers()
        except DetectorError:
            raise self._refuse(
                call, 503, "overloaded_error", "Cleaner: включённый для ключа слой очистки недоступен", "layer_down", _RETRY,
            ) from None

    def handle(self, call: AgentCall) -> AgentReply:
        started = time.perf_counter()

        if not rust.agent_valid_lists(call.body):
            raise self._refuse(call, 400, "invalid_request_error", "Cleaner: неверный список блоков", "body")
        self._prune()
        proto = PROTOCOLS[call.protocol]
        if call.key.upstream != CLIENT:
            return self._handle(call, proto, rust.agent_access(self, call, proto), started)
        access = self._client_headers(call, proto)
        chat_id = str(call.headers.get("x-cleaner-chat", "")).strip()
        rust.agent_require_client(self, call, chat_id)
        # Проверка адреса провайдера и соединение с ним — в одном контексте сторожа (watch.request_scope).
        with self._client_scope(access.connection.base_url):
            return self._handle(call, proto, self._pin_client(call, access), started, chat_id)

    def _handle(self, call: AgentCall, proto: GatewayProtocol, access: _Access, started: float, chat_id: str = "") -> AgentReply:
        client = access.id == CLIENT
        context = chat_id if client else None
        conv_id, session = rust.agent_conversation(self, call, proto, context)
        layers = self._layers(call)
        # Не дать уборке удалить разговор между выбором и продлением.
        with self.repo.lock:
            chat_id = rust.agent_chat(self, call, conv_id, session, context, timedelta(days=AGENT_CHAT_DAYS))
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
        rust.agent_touch(self.repo, call, chat_id, conv_id, prepared)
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
        Ключу client — и sent, только если запрос ушёл провайдеру: для маршрута «что ушло модели»."""
        rust.agent_save_receipt(
            self.repo, call, proto, chat_id, conv_id, access, prepared, _ms(started), status, reason, request_id,
        )

    def _prepare(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access, settings: Settings,
        layers: pipeline.Layers,
    ) -> _Prepared:
        """Шаги 5–7 раздела 8 под замком чата; StaleState — повтор до ATTEMPTS раз."""
        return rust.agent_prepare(
            self, call, proto, chat_id, conv_id, access, settings, layers, ATTEMPTS, AGENT_CHAT_ENTITIES, StaleState,
        )

    def _clean(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access, state: ChatState,
        settings: Settings, layers: pipeline.Layers,
    ) -> tuple[_Prepared, list[LedgerEntry]]:
        # Rust отделяет снимок при первом новом блоке. Оба прохода получают именно этот снимок.
        result = _Prepared(self.repo.chat_secret(chat_id), settings, state, {"in": [], "out": []})
        entries = rust.agent_clean(
            self, call, proto, chat_id, conv_id, access, result,
            lambda direction, keys: self.repo.ledger_wire(chat_id, conv_id, direction, keys),
            lambda unit, direction: self._new(proto, unit, direction, result.state, settings, layers),
            lambda text: pipeline.sanitize(result.state, text, settings, layers),
            lambda unit: proto.placeholder(unit, ledger.REASONS["failed"]),
        )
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
        def sanitize(text):
            return pipeline.sanitize(state, text, settings, layers)

        def model(text):
            return pipeline.sanitize(state, text, settings, detectors=detectors)

        return rust.agent_new(
            proto, unit, state, settings.policies if direction == "in" else None, Policy.BLOCK,
            model if direction == "out" else sanitize, sanitize, ledger.REASONS, _LayerDown,
        )

    # --- отправка и ответ ---------------------------------------------------------------

    def _send(
        self, call: AgentCall, proto: GatewayProtocol, chat_id: str, conv_id: str, access: _Access, prepared: _Prepared,
        started: float, request_id: str,
    ) -> AgentReply:
        delivery = rust.AgentDelivery(self, call, proto, chat_id, conv_id, access, prepared, started, request_id, _ms(started))
        sent = time.perf_counter()
        try:
            pinned_to = {"target": access.target} if access.target is not None else {}     # ключ client
            upstream = self.forward(prepared.out, access.connection, prepared.state, prepared.settings,
                                    passed=proto.passed_back, **pinned_to)
            passthrough, read = delivery.responded(upstream.status, _ms(sent))
            raw = None
            if read:
                try:
                    raw = upstream.read(_BODY_BYTES, strict=upstream.status < 300)
                finally:
                    upstream.close()
        except (cloud.LeakDetected, ProviderError, ValueError) as exc:
            try:
                delivery.failure(exc, _ms(sent))
            except AgentRefused as refusal:
                raise refusal from None
            raise
        if passthrough:
            return delivery.passthrough(upstream.status, upstream.headers, raw)
        try:
            stream = delivery.stream(chat.ChatStream, SecretGuard)
        except BaseException:
            if raw is None:
                upstream.close()
            raise
        if raw is not None:
            return delivery.complete(stream, upstream.status, upstream.headers, raw)
        headers = rust.agent_reply_headers(upstream.headers, True, prepared.journal_error)
        active = (chat_id, request_id, call.key.id)
        with self._guard:
            self._active_receipts.add(active)
        once = threading.Lock()         # не отпускается: конец ответа — один раз, из какого бы потока его ни позвали

        def end(finished: bool, usage: dict[str, int]) -> None:
            nonlocal upstream, delivery, stream
            if not once.acquire(blocking=False):
                return
            try:
                try:
                    upstream.close()
                except Exception as exc:
                    logging.getLogger(__name__).error("Agent stream close failed: kind=%s", type(exc).__name__)
                delivery.finish(stream, finished, usage)
            finally:
                with self._guard:
                    self._active_receipts.discard(active)
                # close живёт до уничтожения HTTP-ответа: после записи он не должен держать тело запроса и снимок
                # из 20 000 сущностей (и заставлять GC обходить их на следующих запросах).
                del upstream, delivery, stream

        events = self._events(proto, upstream, stream, end)

        def close() -> None:
            # Начатый генератор кончается своим finally; не начатый его не выполнит — тогда конец здесь (агент ушёл
            # раньше первого чтения), иначе соединение пула и вход агента остались бы заняты навсегда.
            events.close()
            end(False, {})

        return AgentReply(200, headers, events=events, stop=upstream.abort, close=close)

    def _record(
        self, proto: GatewayProtocol, chat_id: str, conv_id: str, prepared: _Prepared, stream: ProtocolStream,
    ) -> None:
        """Пары «отдано агенту — пришло от модели» — журнал out (7.2.2), своей транзакцией."""
        entries = rust.agent_record(proto, stream.pairs, prepared.secret, conv_id, LedgerEntry)
        if entries:
            self.repo.add_ledger(chat_id, entries)

    @staticmethod
    def _events(
        proto: GatewayProtocol, upstream: egress.Upstream, stream: ProtocolStream, end: Callable[[bool, dict], None],
    ) -> Iterator[bytes]:
        """События агенту по мере прихода; обрыв — уже восстановленная часть и событие error (раздел 12). usage —
        последние числа провайдера по каждому имени: у Anthropic message_delta несёт нарастающий итог."""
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
