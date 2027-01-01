"""Хранилище: содержимое зашифровано, у каждого чата свой ключ, состояние чата — одним столбцом."""
from __future__ import annotations

import sqlite3
import threading
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime as datetime

from cleaner.clock import Clock
from cleaner.core.detect import dictionary as dictionary
from cleaner.core.types import ChatState, EntityType, Settings as Settings
from cleaner.core.types import Policy as Policy
# Нативный репозиторий загружает эти имена из данного модуля.
from cleaner.core.types import CustomPattern as CustomPattern
from cleaner.core.types import default_policies as default_policies
from cleaner.native import rust
from cleaner.storage.codec import state_from_json as state_from_json
from cleaner.storage.codec import state_to_json as state_to_json


class StaleState(Exception):
    """Состояние чата изменилось после чтения: работу нужно повторить на свежем."""


class CheckpointBusy(Exception):
    """Чат удалён, но журнал WAL не усечён: копии его страниц, с ключом, остаются там до следующей
    контрольной точки. Её не пускает другое соединение с базой — копия, eval."""

    def __init__(self, target: str = "", *, gold_count: int = 0):
        super().__init__(target)
        self.gold_count = gold_count


LEDGER_DAYS = 30
AUDIT_DAYS = 365                    # срок хранения журнала (решение владельца 12.11.2026); для долгого — выгрузка CSV
SUFFIXES_KEY = "internal_suffixes.extra"        # внутренние суффиксы администратора (FR-10.5), список JSON


# Слои 4 и 5 по умолчанию для чатов без явного решения (FR-3.8). Слой 4 включён по умолчанию;
# слой 5 — после замера задачи 23 (раздел 19 спецификации).
DEFAULT_LAYERS = {"ner": True, "llm": False}
LABEL_STYLES = ("angle", "square")
# Слои 4 и 5 для ключа шлюза — выключены, пока не включены явно (решение владельца 4, спецификация 2026-10-28).
API_KEY_PREFIX = "ck_"
KEY_LAYERS = {"ner": False, "llm": False}


@dataclass(frozen=True)
class User:
    id: str
    login: str
    password_hash: str
    role: str          # admin | user
    disabled: bool
    auth_source: str = "local"


@dataclass(frozen=True)
class Session:
    token_hash: str
    user_id: str
    csrf: str
    last_seen_at: str
    created_at: str = ""


@dataclass(frozen=True)
class StudioAccess:
    subject: str
    user_id: str | None
    enabled: bool
    user_disabled: bool = False


@dataclass(frozen=True)
class StudioSession:
    issuer: str
    subject: str
    checked_at: str
    access_token_enc: bytes = field(repr=False)


@dataclass(frozen=True)
class Chat:
    id: str
    user_id: str
    title: str
    updated_at: str
    kind: str = "chat"         # chat | agent (чат шлюза, спецификация 2026-10-28, 6.3)
    created_at: str = ""


@dataclass(frozen=True)
class Conversation:
    """Разговор агента (6.3): запросы с одной историей; id — HMAC отпечатка первого сообщения пользователя."""

    id: str
    chat_id: str
    key_id: str
    session: str
    first_seen: str
    last_seen: str
    requests: int


@dataclass(frozen=True)
class LedgerEntry:
    """Запись журнала отправленного (7.2): блок со стороны агента (local) и как он ушёл провайдеру или пришёл от него
    (wire) — JSON блока. withheld — причина удержания (7.4) или ""; counts — замены по типам."""

    conversation: str
    direction: str             # in — блок агента; out — блок модели
    digest: str
    local: str
    wire: str
    withheld: str = ""
    counts: dict[str, int] = field(default_factory=dict, hash=False)


@dataclass
class Item:
    id: str
    seq: int
    kind: str                                            # input | answer
    original: str
    sanitized: str | None
    spans: list[dict] = field(default_factory=list)      # позиции в оригинале, id сущности, замена
    notices: list[dict] = field(default_factory=list)
    exposed: list[str] = field(default_factory=list)     # сущности, открытые в выданном тексте (FR-6.8)
    created_at: str = ""
    source: str = "paste"                                # paste | file | pasted_answer; план «3» добавит api, local
    status: str = "done"                                 # queued | running | done | failed; план «3» добавит partial
    meta: dict = field(default_factory=dict)             # вид файла, страницы, слои, ход, причина отказа — без текста
    model_spans: list[dict] = field(default_factory=list)  # находки слоёв 4–5: start, end, type, source, score
    risk_status: str = ""                                # "" | queued | running | done | failed | interrupted
    reviewed_at: str = ""                                # когда пользователь отметил очищенный текст проверенным; "" — нет
    excluded: bool = False                               # исключён пользователем из запросов облачной модели (10.1)

    @property
    def strict_config(self) -> bool:
        return self.source == "config" or bool(self.meta.get("strict_config"))


@dataclass(frozen=True)
class DictionaryRow:
    id: str
    list: str                     # always | never
    type: EntityType | None
    value: str
    aliases: tuple[str, ...]
    comment: str
    inflect: bool = False         # искать во всех падежах (detect.dictionary.entry)
    created_at: str = ""


@dataclass(frozen=True)
class PatternRow:
    id: str
    name: str
    regex: str
    type: EntityType
    enabled: bool


@dataclass(frozen=True)
class AuditRow:
    id: int
    ts: str
    user_id: str | None
    chat_id: str | None
    event: str
    details: dict


@dataclass(frozen=True)
class GoldRow:
    id: str
    user_id: str | None
    text: str
    spans: list[dict]          # start, end, type, entity (номер сущности в примере), origin
    created_at: str
    metadata: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Provider:
    """Подключение к облачной модели (FR-8.1). Ключ хранится под общим ключом и после сохранения не показывается."""

    id: str
    name: str
    protocol: str              # openai | anthropic
    base_url: str
    auth_style: str            # bearer | x-api-key
    api_key: str
    models: tuple[str, ...]
    max_tokens: int = 4096
    extra_body: dict = field(default_factory=dict, hash=False)
    enabled: bool = True

    def binding(self) -> str:
        """Changing any connection parameter invalidates an approved request."""
        return rust.storage.provider_binding(self)

    def allowed_models(self, key_models: tuple[str, ...]) -> tuple[str, ...]:
        return rust.storage.allowed_models(tuple(self.models), key_models, self.enabled)

    @property
    def key_tail(self) -> str:
        """FR-8.10: видны только последние четыре знака."""
        return rust.storage.key_tail(self.api_key)

    def __repr__(self) -> str:
        return f"Provider(id={self.id!r}, name={self.name!r}, protocol={self.protocol!r}, base_url={self.base_url!r})"


@dataclass(frozen=True)
class ApiKey:
    """Ключ доступа программы (FR-13.1). Самого ключа здесь нет: в базе только его хэш и последние четыре знака."""

    id: str
    user_id: str
    name: str
    tail: str
    disabled: bool
    created_at: str
    last_used_at: str          # "" — не использовался
    upstream: str | None = None                # None — только /api/v1; "provider:<id>" — шлюз к подключению (6.1); "client" — Studio
    models: tuple[str, ...] = ()               # разрешённые модели подключения; пусто — все
    layers: dict[str, bool] = field(default_factory=lambda: dict(KEY_LAYERS), hash=False)     # слои 4 и 5 шлюза
    chat_id: str | None = None                 # текущий чат шлюза
    agent_epoch: int = 0                       # namespace после явного сброса клиента без id разговора
    hold_secrets: bool = True                  # шлюз: секреты и учётные записи в адресах чужих узлов не восстанавливаются


class Repository(rust.storage.RepositoryQueries):
    """Соединение и блокировка общие для Python и Rust. Запросами и транзакциями управляет RepositoryQueries."""

    def __init__(
        self, conn: sqlite3.Connection, master_key: bytes, clock: Clock, *, read_only: bool = False,
        create_key: bool = True,
    ):
        self.conn = conn
        self.master = master_key
        self.clock = clock
        self.lock = threading.RLock()            # одно соединение на процесс: доступ по очереди
        self.global_key = self._load_global_key(create=create_key and not read_only)
        self._chat_delete_hooks: list[weakref.WeakMethod] = []
        self._readers = 0                         # открытые снимки reading()
        self._wal_due = False                     # усечение WAL отложено до закрытия снимков
        self._gold_overview: tuple[int, int, dict] | None = None
        self._audit_purged = ""                   # день последней очистки журнала (_purge_audit)
        self.settings_previews: dict[str, tuple[float, bytes]] = {}  # краткоживущие шифротексты для settings_impact
        if not read_only:
            self._protect_manual_digests()

    _audit_where = staticmethod(rust.storage.audit_where)

    @contextmanager
    def reading(self) -> Iterator[None]:
        """Снимок базы другим соединением этого процесса (оценка влияния настроек) открывается и закрывается внутри:
        пока он открыт, усечение WAL откладывается (truncate_wal), после закрытия последнего — выполняется.
        Не вышло и тогда — событие error CheckpointBusy, как у удаления."""
        with self.lock:
            self._readers += 1
        try:
            yield
        finally:
            self._finish_reading()
