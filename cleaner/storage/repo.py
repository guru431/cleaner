"""Хранилище: содержимое зашифровано, у каждого чата свой ключ, состояние чата — одним столбцом."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
import weakref
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path

from cleaner.clock import Clock
from cleaner.core import cache
from cleaner.core.agent import ledger
from cleaner.core.detect import dictionary
from cleaner.core.entities import hostmap
from cleaner.core.types import ChatState, EntityType, Settings
from cleaner.core.types import Policy as Policy
# Нативный репозиторий загружает эти имена из данного модуля.
from cleaner.core.types import CustomPattern as CustomPattern
from cleaner.core.types import default_policies as default_policies
from cleaner.storage import crypto, db
from cleaner.native import rust
from cleaner.storage.codec import state_from_json as state_from_json
from cleaner.storage.codec import state_to_json
from cleaner.storage.db import transaction


class StaleState(Exception):
    """Состояние чата изменилось после чтения: работу нужно повторить на свежем."""


class CheckpointBusy(Exception):
    """Чат удалён, но журнал WAL не усечён: копии его страниц, с ключом, остаются там до следующей
    контрольной точки. Её не пускает другое соединение с базой — копия, eval."""

    def __init__(self, target: str = "", *, gold_count: int = 0):
        super().__init__(target)
        self.gold_count = gold_count


_CHECKPOINT_ATTEMPTS = 3            # каждая попытка сама ждёт читателей до busy_timeout (5 с)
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
_IN_CHUNK = 500         # отпечатков в одном запросе IN: предел переменных SQLite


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
    """Соединение, блокировки и транзакции. Одиночные запросы и их результаты — в storage_queries.rs."""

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

    def _now(self) -> str:
        return self.clock.now().isoformat(timespec="seconds")

    def _one(self, sql: str, *args: object) -> sqlite3.Row | None:
        with self.lock:
            return self.conn.execute(sql, args).fetchone()

    def _all(self, sql: str, *args: object) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def _run(self, sql: str, *args: object) -> int:
        with self.lock:
            return self.conn.execute(sql, args).rowcount

    @staticmethod
    def _enc(key: bytes, text: str, aad: str) -> bytes:
        return crypto.seal(key, text.encode("utf-8"), aad)

    @staticmethod
    def _dec(key: bytes, blob: bytes, aad: str) -> str:
        return crypto.unseal(key, blob, aad).decode("utf-8")

    def _load_global_key(self, *, create: bool) -> bytes:
        """Ключ словаря организации; при первом запуске создаётся, при чужом главном ключе — ошибка."""
        with self.lock:
            return rust.storage.global_key(self.conn, self.master, create)

    def truncate_wal(self) -> str:
        """Контрольная точка с усечением журнала WAL: truncated; busy — её не пустило другое соединение (копия, eval).
        deferred — открыт снимок этого же процесса (reading): его не ждут три раза по busy_timeout под общим замком,
        а усекают при его закрытии. Занята — ещё попытка; между попытками замок отпущен, чтобы служба не стояла."""
        for _ in range(_CHECKPOINT_ATTEMPTS):
            with self.lock:
                if self._readers:
                    self._wal_due = True
                    return "deferred"
                if rust.storage.checkpoint(self.conn):
                    self._wal_due = False
                    return "truncated"
                self._wal_due = True
        return "busy"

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
            with self.lock:
                self._readers -= 1
                due = self._wal_due and not self._readers
            if due and self.truncate_wal() == "busy":
                self.audit("error", kind=CheckpointBusy.__name__, stage="deferred")

    def rotate_master(self, new_master: bytes) -> int:
        """Смена главного ключа (cleaner key rotate): обёртки ключей чатов и общего ключа перешифровываются новым
        ключом одной транзакцией — не открылась прежним хоть одна, не меняется ничего. При прерывании вызывающий
        проверяет, какой ключ открывает обёртки. Содержимое под ключами чатов и общим ключом не трогается.
        До truncate_wal() прежние обёртки лежат в WAL и открываются прежним ключом.
        Возвращает число чатов."""
        with self.lock:
            with transaction(self.conn):
                count = rust.storage.rotate_master(self.conn, self.master, new_master, self.global_key)
            self.master = new_master
        return count

    # --- пользователи и сессии ---------------------------------------------

    def create_local_user(self, login: str, password_hash: str, role: str) -> str:
        with self.lock, transaction(self.conn):
            return rust.storage.create_local_user(self, login, password_hash, role)

    def set_password(self, user_id: str, password_hash: str, *,
                     expected_hash: str | None = None, session_hash: str | None = None) -> bool:
        """Новый хэш и закрытие сессий — одной транзакцией: и для другого соединения (команда cleaner user)
        нет мгновения, когда пароль уже новый, а сессии по старому ещё действуют. Пароль — у локальных учёток."""
        if (expected_hash is None) != (session_hash is None):
            raise ValueError("expected_hash и session_hash указываются вместе")
        with self.lock, transaction(self.conn):
            return rust.storage.set_password(self.conn, user_id, password_hash, expected_hash, session_hash)

    def set_role(self, user_id: str, role: str) -> bool:
        """Роль учётной записи; чаты, ключи и сессии остаются (права читаются при каждом запросе). Снять роль с
        последнего активного администратора нельзя: проверка и запись — одним UPDATE, и два администратора,
        снимающие роль друг с друга разом, не оставят службу без администратора. False — записи нет или она
        последний активный администратор."""
        with self.lock:
            return rust.storage.set_role(self.conn, user_id, role)

    def set_disabled(self, user_id: str, disabled: bool) -> bool:
        """Отключить последнего активного администратора нельзя — по тому же правилу и тем же одним UPDATE, что
        set_role: два администратора, отключающие друг друга разом, или команда cleaner user disable не оставят службу
        без администратора. False — записи нет или она последний активный администратор."""
        with self.lock, transaction(self.conn):
            return rust.storage.set_disabled(self.conn, user_id, disabled)

    def create_session(self, token_hash: str, user_id: str, csrf: str, password_hash: str) -> bool:
        """Сессия — одной записью и только для того хэша пароля, что проверен при входе, у включённой учётной
        записи. Пока Argon2 проверял пароль, его могли сменить, а запись — отключить: сессии они уже закрыли,
        и новая по отозванному паролю не открывается. False — сессии нет."""
        now = self._now()
        with self.lock:
            return rust.storage.create_session(self.conn, token_hash, user_id, csrf, password_hash, now)

    def studio_access(self, issuer: str) -> list[StudioAccess]:
        return rust.storage.studio_access(self, issuer)

    def set_studio_access(self, issuer: str, subject: str, enabled: bool) -> bool:
        with self.lock, transaction(self.conn):
            return rust.storage.set_studio_access(self.conn, issuer, subject, enabled)

    def consume_studio_flow(self, state_hash: str, expires_at: str) -> bool:
        """Запоминаем использованный браузером state до конца его срока, в том числе при отказе в доступе."""
        with self.lock, transaction(self.conn):
            now = self._now()
            return rust.storage.consume_studio_flow(self.conn, state_hash, expires_at, now)

    def create_studio_session(
        self, issuer: str, subject: str, login: str, token_hash: str, csrf: str, access_token: str,
    ) -> str | None:
        """Сессия и создание отдельного профиля по подтверждённому идентификатору Студии — одной транзакцией."""
        with self.lock, transaction(self.conn):
            return rust.storage.create_studio_session(self, issuer, subject, login, token_hash, csrf, access_token)

    def studio_user(self, issuer: str, subject: str, login: str) -> str | None:
        """Same profile and revocation rules as the browser login."""
        with self.lock, transaction(self.conn):
            return self._studio_user(issuer, subject, login)

    def _studio_user(self, issuer: str, subject: str, login: str) -> str | None:
        return rust.storage.studio_user(self, issuer, subject, login)

    # --- чаты и их элементы --------------------------------------------------

    def _dek(self, chat_id: str) -> bytes:
        with self.lock:
            return rust.storage.chat_key(self.conn, self.master, chat_id)

    def create_chat(self, user_id: str, title: str, label_style: str | None = None, kind: str = "chat",
                    *, chat_id: str | None = None, created_at: datetime | None = None) -> str:
        """kind="agent" — чат шлюза, kind="client" — контекст ключа Studio: состояние в режиме написаний (спецификация
        2026-10-28, 6.3, 11). Без label_style — вид метки из настройки администратора (FR-5.10); чат хранит его в состоянии."""
        chat_id = chat_id or uuid.uuid4().hex
        state = ChatState(chat_id=chat_id, net_key=os.urandom(32), label_style=label_style or self.label_style(),
                          written=kind in ("agent", "client"))
        now = self._now() if created_at is None else created_at.isoformat(timespec="seconds")
        with self.lock:
            rust.storage.create_chat(self.conn, self.master, chat_id, user_id, title, state_to_json(state), (now, kind))
        return chat_id

    def rename_chat(self, chat_id: str, title: str) -> None:
        with self.lock:
            return rust.storage.rename_chat(self.conn, self._dek(chat_id), chat_id, title, self._now())

    def on_chat_deleted(self, callback: Callable[[str], None]) -> None:
        """Подписка живой службы на удаление; хранилище не продлевает жизнь службы и её кэшей."""
        with self.lock:
            self._chat_delete_hooks.append(weakref.WeakMethod(callback))

    def _forget_chat(self, chat_id: str) -> None:
        from cleaner.core.cache import invalidate_chat

        invalidate_chat(chat_id)
        with self.lock:
            alive = [(reference, callback) for reference in self._chat_delete_hooks if (callback := reference()) is not None]
            self._chat_delete_hooks = [reference for reference, _ in alive]
        for _, callback in alive:
            callback(chat_id)

    def delete_chat(self, chat_id: str) -> str:
        """Строки чата и его ключ удаляются (элементы — каскадом схемы: items.chat_id ON DELETE CASCADE, foreign_keys
        включает db.connect); secure_delete перезаписывает их на диске (FR-1.4).

        Копии страниц с ключом чата остаются в файле журнала WAL до контрольной точки, а соединение
        службы живёт долго: контрольная точка с усечением журнала выполняется сразу (truncate_wal).
        Возвращает truncated или deferred — усечение отложено до закрытия снимка оценки этого процесса.
        Не вышло — CheckpointBusy: чат удалён, а молчать о копиях в журнале нельзя.
        """
        return self.delete_chat_with_gold(chat_id, gold=None)[0]

    def delete_chat_with_gold(self, chat_id: str, *, gold: bool | None, shown: str | None = None) -> tuple[str, int]:
        count = self.remove_chat_rows(chat_id, gold=gold, shown=shown)
        return self.finish_deletion(chat_id, count), count

    def remove_chat_rows(self, chat_id: str, *, gold: bool | None, shown: str | None) -> int:
        """Под одним замком SQLite учитывает примеры, а при gold=True удаляет их вместе с чатом."""
        with self.lock, transaction(self.conn):
            examples = self.gold_links(chat_id)
            if shown is not None and shown != self.gold_links_digest(examples):
                raise StaleState(chat_id)
            if examples:
                self._gold_overview = None
            rust.storage.remove_chat_rows(self.conn, self.global_key, chat_id, examples, bool(gold))
            return len(examples)

    def finish_deletion(self, chat_id: str, count: int) -> str:
        self._forget_chat(chat_id)
        wal = self.truncate_wal()
        if wal == "busy":
            raise CheckpointBusy(chat_id, gold_count=count)
        return wal

    def chat_secret(self, chat_id: str) -> bytes:
        """Ключ отпечатков блоков журнала отправленного — выведен из ключа чата (спецификация 2026-10-28, 7.2)."""
        return ledger.chat_secret(self._dek(chat_id))

    def load_state(self, chat_id: str) -> tuple[ChatState, int]:
        with self.lock:
            return rust.storage.load_state(self.conn, self.master, chat_id)

    # --- отмена последней правки (раздел 14) -------------------------------------------

    def save_undo(self, chat_id: str, before: bytes, version: int, action: str) -> bool:
        """Снимок состояния до правки (запись state_to_json) — под ключом чата, как само состояние (SEC-4). Пишется,
        только если версия чата та, что дала правка: успела другая запись — снимка нет, отменять нечего."""
        with self.lock:
            return rust.storage.save_undo(self.conn, self._dek(chat_id), chat_id, before, version, action)

    def undo_snapshot(self, chat_id: str) -> tuple[ChatState, str, int, int] | None:
        """Снимок до правки, её вид, версия чата, которую дала правка, и нынешняя версия: снимок действует, только
        пока они равны. None — снимка нет."""
        with self.lock:
            return rust.storage.undo_snapshot(self.conn, self.master, chat_id)

    def _item(self, row: sqlite3.Row, key: bytes) -> Item:
        return rust.storage.item(key, row)

    def items(self, chat_id: str) -> list[Item]:
        with self.lock:
            key = self._dek(chat_id)
            return rust.storage.items(self.conn, key, chat_id)

    def item(self, chat_id: str, item_id: str) -> Item | None:
        with self.lock:
            return rust.storage.read_item(self, chat_id, item_id)


    def last_request(self, chat_id: str) -> dict[int, str] | None:
        with self.lock:
            return rust.storage.last_request(self.conn, self.master, chat_id)

    def remember_request(self, chat_id: str, elements: dict[int, str]) -> None:
        with self.lock:
            return rust.storage.remember_request(self.conn, self.master, chat_id, elements)

    def manual_digest(self, chat_id: str, digest: str) -> str:
        return rust.storage.manual_digest(self._dek(chat_id), digest.encode("ascii"))

    def _protect_manual_digests(self) -> None:
        if not rust.storage.legacy_digests(self):
            return
        with self.lock, transaction(self.conn):
            rust.storage.protect_manual_digests(self.conn, self.master)
        self.truncate_wal()

    def save_manual_transfer(self, chat_id: str, transfer_id: str, digest: str, count: int, state: ChatState) -> None:
        with self.lock:
            return rust.storage.save_manual_transfer(self.conn, self._dek(chat_id), chat_id, transfer_id,
                                                     digest.encode("ascii"), count, state_to_json(state))

    def manual_transfer_state(self, chat_id: str, transfer: sqlite3.Row) -> ChatState:
        with self.lock:
            return rust.storage.manual_transfer_state(self._dek(chat_id), chat_id, transfer)

    def add_item(self, chat_id: str, item: Item, *, validate: Callable[[], None] | None = None) -> Item:
        """Элемент в очередь фоновой обработки: состояние чата не меняется. Возвращается с номером."""
        now = self._now()
        with self.lock, transaction(self.conn):
            key = self._dek(chat_id)
            if validate is not None:
                validate()
            seq = rust.enqueue_item(self.conn, key, chat_id, item, now)
        return replace(item, seq=seq, created_at=now)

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
        now = self._now()
        with self.lock, transaction(self.conn):
            key = self._dek(chat_id)
            if validate is not None:
                validate()
            if not rust.commit_chat(self.conn, key, chat_id, state_to_json(state), version, now,
                                    (new_items, updated_items, ledger)):
                raise StaleState(chat_id)
            return

    def set_item_status(self, chat_id: str, item_id: str, status: str, error: str | None = None, *, cancelled=False) -> None:
        """Состояние обработки. error — причина отказа для пользователя, без его данных (FR-2.9)."""
        with self.lock:
            return rust.storage.update_meta(self.conn, chat_id, item_id, status, error, cancelled, None)

    def queue_item(self, chat_id: str, item_id: str) -> bool:
        """Готовый или отказавший входной текст — снова в очередь, одним UPDATE. False — он уже в очереди
        или в работе: двойное нажатие «Повторить» не запускает модели дважды. Причина и ход стираются."""
        with self.lock, transaction(self.conn):
            return rust.storage.queue_item(self.conn, chat_id, item_id)

    def set_item_progress(self, chat_id: str, item_id: str, progress: str) -> None:
        """Ход долгой обработки, например «3/12» страниц распознавания (NFR-4)."""
        with self.lock:
            return rust.storage.update_meta(self.conn, chat_id, item_id, None, None, False, progress)

    def set_item_original(self, chat_id: str, item_id: str, text: str, meta: dict) -> None:
        """Текст, извлечённый из файла, — сразу, до очистки: при сбое очистки его можно очистить заново."""
        with self.lock:
            return rust.storage.set_original(self.conn, self._dek(chat_id), chat_id, item_id, text, meta, None)

    def finish_answer(self, chat_id: str, item_id: str, text: str, status: str, meta: dict) -> None:
        """Ответ модели по окончании потока: текст, как получен, состояние и meta — одной записью."""
        with self.lock:
            return rust.storage.set_original(self.conn, self._dek(chat_id), chat_id, item_id, text, meta, status)

    def fail_interrupted(self, reason: str, file_reason: str | None = None) -> int:
        """При старте службы: обработка, прерванная остановкой, — отказ с причиной (NFR-6). Число таких элементов.
        file_reason — у файла, текст которого ещё не извлечён (в meta нет kind, его пишет set_item_original): файл
        не хранится, и запустить обработку ещё раз нельзя."""
        with self.lock, transaction(self.conn):
            return rust.storage.fail_interrupted(self.conn, reason, file_reason)

    def queue_risk(self, chat_id: str, item_id: str, current: tuple[str, ...]) -> str | None:
        """Проверка риска — в очередь из состояний current с новым заданием, одним UPDATE; None — её уже
        поставили: двойное нажатие не запускает модель дважды. Задание сверяют все её дальнейшие переходы."""
        job = uuid.uuid4().hex
        with self.lock:
            return job if rust.storage.risk_transition(self.conn, chat_id, item_id, job, current, None) else None

    def set_item_risk_status(self, chat_id: str, item_id: str, job: str, status: str, current: tuple[str, ...]) -> bool:
        """Переход проверки риска — только своего задания и из состояний current, одним UPDATE; False — перехода
        не было. Проверку, которую отменила смена очищенного текста (commit_chat), задание не продолжает, а
        отказ прежнего задания не ложится на новую проверку того же элемента."""
        with self.lock:
            return rust.storage.risk_transition(self.conn, chat_id, item_id, job, current, status)

    def set_item_risk(self, chat_id: str, item_id: str, job: str, sanitized: str | None, risk: dict) -> bool:
        """Догадки локальной модели: верная догадка — это оригинал, поэтому они зашифрованы (FR-9.3).

        Записываются, только пока идёт это задание и очищенный текст тот, что видела модель (sanitized); False —
        проверку отменила смена текста, её место заняла новая или чат удалён. Задание стирает commit_chat — он
        один меняет очищенный текст; сверка самого текста — на случай записи мимо него."""
        with self.lock:
            return rust.storage.set_item_risk(self, chat_id, item_id, job, sanitized, risk)

    def mark_reviewed(self, chat_id: str, item_id: str, digest: str) -> bool:
        """Отметка «проверено пользователем» — только готовому входному тексту и только тому очищенному тексту,
        который пользователь видел (digest — sha256 показанного): если текст сменили, пока страница была открыта,
        отмечать нечего. False — отметки нет. Снимает её commit_chat при смене очищенного текста."""
        with self.lock:
            return rust.storage.mark_reviewed(self, chat_id, item_id, digest)

    # --- элементы, исключённые из запросов облачной модели (раздел 10.1) --------------

    def set_excluded(self, chat_id: str, shown: Iterable[int], excluded: Iterable[int]) -> None:
        """Выбор «Состава запроса»: у показанных номеров (shown) отметка ставится исключённым и снимается с остальных;
        у непоказанных элементов не меняется. Пишутся только номера элементов чата: форма может прислать сколько угодно
        чужих номеров, и по UPDATE на каждый держали бы общий замок секунды."""
        shown, excluded = set(shown), set(excluded)
        with self.lock, transaction(self.conn):
            return rust.storage.set_excluded(self.conn, chat_id, shown, excluded)

    def item_risk(self, chat_id: str, item_id: str) -> dict | None:
        with self.lock:
            return rust.storage.item_risk(self, chat_id, item_id)

    # --- слои 4 и 5 в чате (FR-3.8) -------------------------------------------------

    def set_chat_layer(self, chat_id: str, layer: str, enabled: bool) -> None:
        with self.lock, transaction(self.conn):
            return rust.storage.set_chat_layer(self.conn, chat_id, layer, bool(enabled))

    # --- подключения к облачным моделям (FR-8.1, FR-8.3) --------------------------------

    def add_provider(self, provider: Provider) -> str:
        provider_id = uuid.uuid4().hex
        with self.lock:
            rust.storage.save_provider(self.conn, self.global_key, provider_id, provider, provider.api_key, self._now())
        return provider_id

    def update_provider(self, provider: Provider, api_key: str | None) -> None:
        """api_key None — ключ прежний: после сохранения он в форму не возвращается (FR-8.10)."""
        with self.lock, transaction(self.conn):
            return rust.storage.save_provider(self.conn, self.global_key, provider.id, provider, api_key, None)

    def provider_usage(self, provider: Provider) -> dict:
        with self.lock:
            return rust.storage.provider_usage(self.conn, provider.id, provider.models)

    # --- ключи доступа программ (FR-13.1) ------------------------------------------

    def add_api_key(
        self, user_id: str, name: str, token_hash: str, tail: str,
        upstream: str | None = None, models: tuple[str, ...] = (), layers: dict[str, bool] | None = None,
        hold_secrets: bool = True,
    ) -> str:
        """Доступ к модели (upstream, models) задаётся при создании и не меняется: другой доступ — новый ключ."""
        key_id = uuid.uuid4().hex
        with self.lock:
            rust.storage.add_api_key(self.conn, self.global_key, (key_id, user_id, name, token_hash, tail),
                                     (upstream, models, layers or KEY_LAYERS, hold_secrets), KEY_LAYERS, self._now())
        return key_id

    def api_keys(self, user_id: str | None = None) -> list[ApiKey]:
        """Ключи пользователя, None — всех; новые первыми."""
        return rust.storage.api_keys(self, self.global_key, KEY_LAYERS, user_id)

    # --- разговоры агентов и журнал отправленного (спецификация 2026-10-28, 6.3, 7) -------------

    def _ledger_cutoff(self):
        return (self.clock.now() - timedelta(days=LEDGER_DAYS)).isoformat(timespec="seconds")

    def chat_conversations(self, chat_id: str) -> list[Conversation]:
        """Разговоры чата шлюза — для его страницы; новые первыми."""
        return rust.storage.chat_conversations(self, chat_id, self._ledger_cutoff())

    def agent_conversation_activity(self, user_id: str) -> dict[str, list[tuple[str, str]]]:
        """Чат владельца → пары (ключ, время последнего запроса) действующих разговоров, новые первыми."""
        return rust.storage.conversation_activity(self, user_id, self._ledger_cutoff())

    def conversation(self, conv_id: str) -> Conversation | None:
        with self.lock:
            return rust.storage.active_conversation(self, conv_id)

    def add_conversation(self, conv_id: str, chat_id: str, key_id: str, session: str) -> Conversation:
        """Новый разговор в чате; уже записанный (параллельный запрос успел первым) остаётся в своём чате."""
        now = self._now()
        with self.lock, transaction(self.conn):
            return rust.storage.add_conversation(self.conn, conv_id, chat_id, key_id, session, now)

    def _insert_ledger(self, key: bytes, entries: Iterable[LedgerEntry], now: str) -> list[LedgerEntry]:
        """Под замком и в транзакции вызывающего. INSERT OR IGNORE: блок, записанный параллельным запросом, остаётся
        первым — его вид уже ушёл провайдеру."""
        return rust.store_ledger(self.conn, key, entries, now)

    def add_ledger(self, chat_id: str, entries: Iterable[LedgerEntry]) -> list[LedgerEntry]:
        """Сохранить доставленные блоки или пары ответа без повторной записи состояния."""
        with self.lock, transaction(self.conn):
            key = self._dek(chat_id)
            return self._insert_ledger(key, entries, self._now())

    def ledger_get(self, chat_id: str, conversation: str, direction: str, digests: list[str]) -> dict[str, LedgerEntry]:
        """Записанные блоки разговора по отпечаткам; расшифровываются только найденные."""
        with self.lock:
            key = self._dek(chat_id)
            return rust.storage.ledger_get(self, key, conversation, direction, digests, _IN_CHUNK, False)

    def ledger_wire(self, chat_id: str, conversation: str, direction: str, digests: list[str]) -> dict[str, str]:
        """Для повтора у провайдера читается только уже отправленная копия блока."""
        if not digests:
            return {}
        with self.lock:
            key = self._dek(chat_id)
            return rust.storage.ledger_get(self, key, conversation, direction, digests, _IN_CHUNK, True)

    def touch_ledger(self, chat_id: str, conversation: str, direction: str, digests: list[str]) -> None:
        """Повторённые блоки — время последнего повтора (для просмотра)."""
        if not digests:
            return
        now = self._now()
        with self.lock, transaction(self.conn):
            return rust.storage.touch_ledger(self.conn, conversation, direction, digests, _IN_CHUNK, now)

    def ledger_page(self, chat_id: str, offset: int, limit: int) -> list[tuple[LedgerEntry, str]]:
        """Записи журнала чата шлюза — новые первыми — и время первой записи каждой; limit -1 — все."""
        with self.lock:
            key, rows = rust.storage.history_rows(self, chat_id, offset, limit, False)
        return rust.storage.ledger_page(key, rows)

    def add_agent_receipt(self, chat_id: str, conversation: str, receipt: dict, receipt_id: str | None = None) -> str:
        """Квитанция перечисляет отпечатки всех блоков запроса, и повторённых, — объём разговора растёт как квадрат числа
        ходов; JSON сжимается zlib перед шифрованием (спецификация 2026-10-28, 10.4). receipt_id — id запроса, выданный
        клиенту до отправки (ключ client, X-Cleaner-Request); без него — новый."""
        request_id = receipt_id or uuid.uuid4().hex
        data = rust.storage.receipt_data(receipt)
        with self.lock:
            rust.storage.store_receipt(self.conn, self._dek(chat_id), request_id, conversation, self._now(), data)
        return request_id

    def agent_receipts(self, chat_id: str, offset: int = 0, limit: int = 20) -> list[dict]:
        with self.lock:
            key, rows = rust.storage.history_rows(self, chat_id, offset, limit, True)
        return rust.storage.receipts(key, rows)

    def agent_receipt(self, chat_id: str, request_id: str) -> dict | None:
        with self.lock:
            return rust.storage.read_receipt(self, chat_id, request_id)

    def prune_agent(self, before: str) -> int:
        """Удаляет просроченные разговоры и осиротевшие чаты, включая просроченные текущие чаты ключей."""
        with self.lock, transaction(self.conn):
            expired, orphans = rust.storage.prune_agent(self.conn, before)
            if orphans:
                self.audit("agent_pruned", chats=len(orphans))
        for chat_id in orphans:
            self._forget_chat(chat_id)
        if expired or orphans:
            with self.lock:
                self._wal_due = True
        if self._wal_due and self.truncate_wal() == "busy":
            self.audit("error", kind=CheckpointBusy.__name__, stage="agent_prune", chats=len(orphans))
            raise CheckpointBusy(orphans[0] if orphans else "")
        return len(orphans)

    # --- эталонный набор (FR-6.10, QA-1) -----------------------------------------------

    def add_gold(self, user_id: str | None, text: str, spans: list[dict], metadata: dict | None = None,
                 *, source_item: tuple[str, str, int] | None = None, shown: str | None = None) -> str:
        metadata = metadata or {}
        with self.lock, transaction(self.conn):
            return rust.storage.save_gold(self, user_id, text, spans, metadata, source_item, shown)

    def gold_overview(self) -> tuple[int, dict]:
        from cleaner.eval.coverage import matrix

        with self.lock:
            return rust.storage.gold_overview(self, matrix)

    def delete_gold(self, gold_id: str) -> bool:
        with self.lock:
            deleted = rust.storage.delete_gold(self, gold_id)
        if deleted and self.truncate_wal() == "busy":
            self.audit("error", kind=CheckpointBusy.__name__, stage="gold_delete")
        return deleted

    def gold_item_revision(self, chat_id: str, item_id: str, text: str) -> str:
        """Версия сохранённых полей для формы. Перешифрование при правке меняет отпечаток."""
        with self.lock:
            links = self.gold_links(chat_id)
            return rust.storage.gold_revision(self.conn, self.global_key, item_id, text, links)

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

    def _insert_dictionary(
        self, list_: str, value: str, type_: EntityType | None, aliases: tuple[str, ...], comment: str,
        inflect: bool = False, *, entry_id: str = "", created_at: str = "",
    ) -> str:
        entry_id = entry_id or uuid.uuid4().hex
        if not created_at:
            created_at = next(self.dictionary_timestamps())
        key = self.global_key
        rust.storage.insert_dictionary(self.conn, key, (entry_id, list_, type_.value if type_ else None),
                                       value, aliases, comment, (created_at, inflect))
        return entry_id

    def add_dictionary(
        self, list_: str, value: str, type_: EntityType | None = None, aliases: tuple[str, ...] = (), comment: str = "",
        inflect: bool = False,
    ) -> str:
        with self.lock, transaction(self.conn):
            if self.in_dictionary(list_, value):
                raise ValueError("Такое значение уже есть в этом списке")
            return self._insert_dictionary(list_, value, type_, aliases, comment, inflect)

    def add_dictionary_many(
        self, list_: str, values: list[str], type_: EntityType | None = None, inflect: bool = False,
        aliases: dict[str, list[str]] | None = None,
    ) -> int:
        """Импорт из CSV: тысячи строк одной транзакцией, а не по записи на диск каждая."""
        with self.lock, transaction(self.conn):
            return rust.storage.import_dictionary(self, list_, values, type_.value if type_ else None,
                                                  inflect, aliases or {})

    def update_dictionary(self, entry_id: str, aliases: tuple[str, ...], comment: str, inflect: bool) -> None:
        """Правка записи: варианты, комментарий и отметка падежей; значение, список и тип не меняются."""
        key = self.global_key
        with self.lock:
            rust.storage.update_dictionary(self.conn, key, entry_id, aliases, comment, inflect)
        dictionary.inflected.cache_clear()

    def add_pattern(self, name: str, regex: str, type_: EntityType) -> str:
        pattern_id = uuid.uuid4().hex
        with self.lock:
            rust.storage.add_pattern(self.conn, self.global_key, pattern_id, name, regex, type_.value)
        return pattern_id

    def internal_suffixes(self) -> tuple[str, ...]:
        raw = self.setting(SUFFIXES_KEY)
        return hostmap.normalize_suffixes(tuple(json.loads(raw))) if raw else ()

    def settings(self, *, apply_suffixes: bool = True) -> Settings:
        """Настройки ядра. Значения «никогда не скрывать» приводятся к нижнему регистру здесь, на границе. Здесь же
        читаются внутренние суффиксы администратора. Оценки с согласованным снимком применяют его локально."""
        suffixes = self.internal_suffixes()
        if apply_suffixes and hostmap.set_extra_suffixes(suffixes):
            cache.clear_strings()
        rows = self.dictionary()
        return rust.storage.settings(self, rows, suffixes)

    # --- журнал и копия --------------------------------------------------------

    def audit(self, event: str, user_id: str | None = None, chat_id: str | None = None, **details: object) -> None:
        """Только идентификаторы и счётчики: оригиналы и тексты сюда не передаются (FR-11.2)."""
        now = self.clock.now()
        with self.lock:
            self._audit_row(now, event, user_id, chat_id, **details)
            if not self.conn.in_transaction and self._audit_purged != now.date().isoformat():
                self._purge_audit(now)

    def _audit_row(self, now, event, user_id=None, chat_id=None, **details):
        return rust.storage.audit_row(self.conn, now.isoformat(timespec="seconds"), event, user_id, chat_id, details)

    def _purge_audit(self, now: datetime) -> None:
        """Раз в сутки — с первым событием после запуска и после смены дня — удаляет события старше AUDIT_DAYS одним
        DELETE по индексу audit_by_ts, под замком вызывающего. Число удалённых записывается той же транзакцией."""
        with transaction(self.conn):
            before = (now - timedelta(days=AUDIT_DAYS)).isoformat(timespec="seconds")
            rust.storage.purge_audit(self.conn, now.isoformat(timespec="seconds"), before, AUDIT_DAYS)
        self._audit_purged = now.date().isoformat()

    _audit_where = staticmethod(rust.storage.audit_where)

    def audit_sums(
        self, event: str, fields: tuple[str, ...], counters: tuple[str, ...], since: str | None = None,
        before: str | None = None,
    ) -> list[dict]:
        """Суммы счётчиков событий отбора по значениям полей подробностей — агрегатом SQLite по индексу, без загрузки
        и разбора каждой строки (отчёт «Сохранность меток» за 30 дней — это все ответы шлюза). Строка: поля (None, если
        поля нет), events — число событий, счётчики — суммы. Имена полей и счётчиков — из кода, не из запроса."""
        with self.lock:
            return rust.storage.audit_sums(self.conn, event, fields, counters, since, before)

    def audit_events(
        self, event: str | None = None, user_id: str | None = None,
        since: str | None = None, before: str | None = None, limit: int | None = 200,
        kind: str | None = None, offset: int = 0,
    ) -> list[AuditRow]:
        """Свежие первыми. since и before — начало строки ISO: «2026-10-14» отбирает с начала суток (UTC).
        limit None — без предела; kind — поле kind в подробностях (вид ошибки);
        offset — сколько свежих пропустить (страницы журнала). Порядок — по времени, затем по номеру: его дают сами
        индексы audit_by_event и audit_by_ts (номер строки — их последний столбец); «ORDER BY id» при отборе по событию
        сортировал бы все его строки во временном B-дереве."""
        return rust.storage.audit_events(self, (event, user_id, since, before, kind), limit, offset)

    @contextmanager
    def audit_export(self, event, user_id, since, before) -> Iterator[tuple[int, Iterator[list[AuditRow]]]]:
        """Freeze the selected audit rows, then read the snapshot in batches outside the repository lock."""
        with closing(sqlite3.connect("", check_same_thread=False)) as snapshot:
            with self.lock:
                now = self.clock.now()
                if self._audit_purged != now.date().isoformat():
                    self._purge_audit(now)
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
