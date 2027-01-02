"""Хранилище: содержимое зашифровано, у каждого чата свой ключ, состояние чата — одним столбцом."""
from __future__ import annotations

import sqlite3
import threading
import weakref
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


class StaleState(Exception):
    """Состояние чата изменилось после чтения: работу нужно повторить на свежем."""


class CheckpointBusy(Exception):
    """Чат удалён, но журнал WAL не усечён: копии его страниц, с ключом, остаются там до следующей
    контрольной точки. Её не пускает другое соединение с базой — копия, eval."""

    def __init__(self, target: str = "", *, gold_count: int = 0):
        super().__init__(target)
        self.gold_count = gold_count


LEDGER_DAYS = rust.storage.LEDGER_DAYS
AUDIT_DAYS = rust.storage.AUDIT_DAYS
SUFFIXES_KEY = rust.storage.SUFFIXES_KEY
DEFAULT_LAYERS = rust.storage.DEFAULT_LAYERS
LABEL_STYLES = rust.storage.LABEL_STYLES
API_KEY_PREFIX = "ck_"
KEY_LAYERS = rust.storage.KEY_LAYERS


User = rust.storage.User
Session = rust.storage.Session
StudioAccess = rust.storage.StudioAccess
StudioSession = rust.storage.StudioSession
Conversation = rust.storage.Conversation
Chat = rust.storage.Chat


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


DictionaryRow = rust.storage.DictionaryRow
PatternRow = rust.storage.PatternRow
AuditRow = rust.storage.AuditRow
GoldRow = rust.storage.GoldRow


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


ApiKey = rust.storage.ApiKey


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
