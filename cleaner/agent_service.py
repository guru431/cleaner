"""Шлюз для агентов (спецификация 2026-10-28, раздел 8): ключ → чат шлюза → блоки по журналу отправленного или очистка →
провайдер → восстановленный поток → журнал. Всё, что зависит от протокола агента, — объект протокола
(core/agent/protocol.py); доступ — по подключению Cleaner.

Тело запроса, ответ модели, ключ подключения и ключ Cleaner не попадают ни в журнал событий, ни в сообщения об ошибках
(SEC-11, FR-11.2): туда — идентификаторы, числа и коды."""
from __future__ import annotations

import re
import threading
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
        rust.agent_prune(self)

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
        return rust.agent_check(self, key, user, family, model, tls, login, upstream, authorization)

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

    def client_models(self, call: AgentCall) -> AgentReply:
        """GET /models с ключом клиента внутри проверки и закрепления адреса."""
        return rust.agent_client_models(self, call)

    # --- запрос ------------------------------------------------------------------------

    def handle(self, call: AgentCall) -> AgentReply:
        return rust.agent_handle(self, call)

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
        return rust.agent_clean(self, call, proto, chat_id, conv_id, access, state, settings, layers)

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
        return rust.agent_new(proto, unit, direction, state, settings, layers)

    # --- отправка и ответ ---------------------------------------------------------------

    def _stream_reply(
        self, proto: GatewayProtocol, headers: dict[str, str], upstream: egress.Upstream, stream: ProtocolStream,
        end: Callable[[bool, dict], None],
    ) -> AgentReply:
        """Закрытие генератора и явная отмена делят один вызов завершения в Rust."""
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
        rust.agent_record(self.repo, proto, chat_id, stream.pairs, prepared.secret, conv_id, LedgerEntry)

    @staticmethod
    def _events(
        proto: GatewayProtocol, upstream: egress.Upstream, stream: ProtocolStream, end: Callable[[bool, dict], None],
    ) -> Iterator[bytes]:
        """События агенту по мере прихода; обрыв — уже восстановленная часть и событие error (раздел 12). usage —
        последние числа провайдера по каждому имени: у Anthropic message_delta несёт нарастающий итог."""
        frames = rust.AgentFrames(proto.name, stream)
        try:
            try:
                source = iter(sse_events(upstream.lines()))
                while (frame := frames.read_from(source, DONE)) is not None:
                    yield frame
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
