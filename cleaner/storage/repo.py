"""Хранилище: содержимое зашифровано, у каждого чата свой ключ, состояние чата — одним столбцом."""
from __future__ import annotations

import sqlite3
import threading
import weakref
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime as datetime, timedelta
from pathlib import Path

from cleaner.clock import Clock
from cleaner.core.agent import ledger
from cleaner.core.detect import dictionary as dictionary
from cleaner.core.types import ChatState, EntityType, Settings as Settings
from cleaner.core.types import Policy as Policy
# Нативный репозиторий загружает эти имена из данного модуля.
from cleaner.core.types import CustomPattern as CustomPattern
from cleaner.core.types import default_policies as default_policies
from cleaner.storage import crypto, db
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
    """Соединение для Rust RepositoryQueries и адаптеры Python для снимков, каталогов и выгрузок."""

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

    # --- служебное ---------------------------------------------------------

    @staticmethod
    def _enc(key: bytes, text: str, aad: str) -> bytes:
        return crypto.seal(key, text.encode("utf-8"), aad)

    @staticmethod
    def _dec(key: bytes, blob: bytes, aad: str) -> str:
        return crypto.unseal(key, blob, aad).decode("utf-8")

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

    # --- чаты и их элементы --------------------------------------------------

    def on_chat_deleted(self, callback: Callable[[str], None]) -> None:
        """Подписка живой службы на удаление; хранилище не продлевает жизнь службы и её кэшей."""
        with self.lock:
            self._chat_delete_hooks.append(weakref.WeakMethod(callback))

    def delete_chat(self, chat_id: str) -> str:
        """Строки чата и его ключ удаляются (элементы — каскадом схемы: items.chat_id ON DELETE CASCADE, foreign_keys
        включает db.connect); secure_delete перезаписывает их на диске (FR-1.4).

        Копии страниц с ключом чата остаются в файле журнала WAL до контрольной точки, а соединение
        службы живёт долго: контрольная точка с усечением журнала выполняется сразу (truncate_wal).
        Возвращает truncated или deferred — усечение отложено до закрытия снимка оценки этого процесса.
        Не вышло — CheckpointBusy: чат удалён, а молчать о копиях в журнале нельзя.
        """
        return self.delete_chat_with_gold(chat_id, gold=None)[0]

    def chat_secret(self, chat_id: str) -> bytes:
        """Ключ отпечатков блоков журнала отправленного — выведен из ключа чата (спецификация 2026-10-28, 7.2)."""
        return ledger.chat_secret(self._dek(chat_id))

    def _item(self, row: sqlite3.Row, key: bytes) -> Item:
        return rust.storage.item(key, row)

    def commit_chat(
        self, chat_id: str, state: ChatState, version: int,
        new_items: Iterable[Item] = (), updated_items: Iterable[Item] = (), ledger: Iterable[LedgerEntry] = (),
        *, validate: Callable[[], None] | None = None,
    ) -> None:
        """Состояние, элементы и записи журнала отправленного — одной транзакцией. StaleState, если чат успели изменить.

        Если очищенный текст элемента изменился, догадки проверки риска стираются, а идущая проверка
        отменяется вместе с её заданием: они о прежнем тексте (FR-9.3). Так же снимается отметка
        «проверено пользователем»: проверяли прежний текст. Сравнение — здесь, а не у вызывающего:
        так его не обойти.
        """
        self._commit_chat(chat_id, state, version, new_items, updated_items, ledger, validate)

    def _ledger_cutoff(self):
        return (self.clock.now() - timedelta(days=LEDGER_DAYS)).isoformat(timespec="seconds")

    @staticmethod
    def gold_links_digest(examples: dict[str, dict]) -> str:
        return rust.storage.links_digest(examples)

    def chat_gold(self, chat_id: str) -> list[str]:
        return list(self.gold_links(chat_id))

    # --- словарь, шаблоны, политики -------------------------------------------

    def dictionary_timestamps(self) -> Iterator[str]:
        """Следующие отметки в порядке вставки внутри одной транзакции импорта."""
        step = timedelta(microseconds=1)
        stamp = rust.storage.dictionary_start(self, step)
        while True:
            yield stamp.isoformat(timespec="microseconds")
            stamp += step

    # --- журнал и копия --------------------------------------------------------

    _audit_where = staticmethod(rust.storage.audit_where)

    @contextmanager
    def audit_export(self, event, user_id, since, before) -> Iterator[tuple[int, Iterator[list[AuditRow]]]]:
        """Freeze the selected audit rows, then read the snapshot in batches outside the repository lock."""
        with closing(sqlite3.connect("", check_same_thread=False)) as snapshot:
            with self.lock:
                self._purge_audit(self.clock.now())
                rust.storage.audit_snapshot(self.conn, snapshot, (event, user_id, since, before, None))

            def batches():
                with closing(rust.storage.audit_cursor(snapshot)) as rows:
                    while chunk := rows.fetchmany(256):
                        yield rust.storage.audit_rows(chunk)

            with closing(batches()) as pages:
                yield snapshot.total_changes, pages

    def backup(self, target: Path) -> None:
        """Копия базы средствами SQLite, без остановки службы. Ключ в копию не входит."""
        path = rust.storage.database_path(self)
        if not path:
            with self.lock:
                db.backup(self.conn, target)
            return
        with self.reading(), closing(db.connect(path, read_only=True)) as source:
            db.backup(source, target)
