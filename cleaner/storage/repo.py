"""Хранилище: содержимое зашифровано, у каждого чата свой ключ, состояние чата — одним столбцом."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import uuid
import weakref
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path

from cleaner.clock import Clock
from cleaner.core import cache
from cleaner.core.agent import ledger
from cleaner.core.detect import dictionary
from cleaner.core.entities import hostmap
from cleaner.core.types import ChatState, CustomPattern, EntityType, Policy, Settings, default_policies
from cleaner.storage import crypto, db
from cleaner.native import rust
from cleaner.storage.codec import state_from_json, state_to_json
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
        if rust is not None:
            return rust.storage.provider_binding(self)
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True, default=str).encode()).hexdigest()

    def allowed_models(self, key_models: tuple[str, ...]) -> tuple[str, ...]:
        if rust is not None:
            return rust.storage.allowed_models(tuple(self.models), key_models, self.enabled)
        return tuple(m for m in self.models if not key_models or m in key_models) if self.enabled else ()

    @property
    def key_tail(self) -> str:
        """FR-8.10: видны только последние четыре знака."""
        if rust is not None:
            return rust.storage.key_tail(self.api_key)
        return self.api_key[-4:] if len(self.api_key) > 4 else ""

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


class Repository:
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
        if rust is not None:
            with self.lock:
                return rust.storage.global_key(self.conn, self.master, create)
        row = self._one("SELECT value FROM settings WHERE key = 'global_dek'")
        if row is not None:
            return crypto.unseal(self.master, base64.b64decode(row["value"]), "global-dek")
        if not create:
            raise crypto.CryptoError("Ключ словаря отсутствует в базе")
        key = crypto.new_key()
        sealed = base64.b64encode(crypto.seal(self.master, key, "global-dek")).decode("ascii")
        self._run("INSERT INTO settings(key, value) VALUES ('global_dek', ?)", sealed)
        return key

    def truncate_wal(self) -> str:
        """Контрольная точка с усечением журнала WAL: truncated; busy — её не пустило другое соединение (копия, eval).
        deferred — открыт снимок этого же процесса (reading): его не ждут три раза по busy_timeout под общим замком,
        а усекают при его закрытии. Занята — ещё попытка; между попытками замок отпущен, чтобы служба не стояла."""
        for _ in range(_CHECKPOINT_ATTEMPTS):
            with self.lock:
                if self._readers:
                    self._wal_due = True
                    return "deferred"
                if not self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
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
                if rust is not None:
                    count = rust.storage.rotate_master(self.conn, self.master, new_master, self.global_key)
                else:
                    rows = self.conn.execute("SELECT id, dek_wrapped FROM chats").fetchall()
                    for row in rows:
                        aad = f"chat-dek:{row['id']}"
                        wrapped = crypto.seal(new_master, crypto.unseal(self.master, row["dek_wrapped"], aad), aad)
                        self.conn.execute("UPDATE chats SET dek_wrapped = ? WHERE id = ?", (wrapped, row["id"]))
                    sealed = base64.b64encode(crypto.seal(new_master, self.global_key, "global-dek")).decode("ascii")
                    self.conn.execute("UPDATE settings SET value = ? WHERE key = 'global_dek'", (sealed,))
                    count = len(rows)
            self.master = new_master
        return count

    # --- пользователи и сессии ---------------------------------------------

    @staticmethod
    def _user(row: sqlite3.Row | None) -> User | None:
        if row is None:
            return None
        if rust is not None:
            return rust.storage.user(row)
        return User(row["id"], row["login"], row["password_hash"], row["role"], bool(row["disabled"]), row["auth_source"])

    def create_user(self, login: str, password_hash: str, role: str, *, auth_source: str = "local") -> str:
        user_id = uuid.uuid4().hex
        self._run(
            "INSERT INTO users(id, login, password_hash, role, disabled, created_at, auth_source) VALUES (?, ?, ?, ?, 0, ?, ?)",
            user_id, login, password_hash, role, self._now(), auth_source,
        )
        return user_id

    def create_local_user(self, login: str, password_hash: str, role: str) -> str:
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.create_local_user(self, login, password_hash, role)
            if any(user.login.strip().lower() == login.lower() for user in self.users()):
                raise ValueError("Такой логин уже есть")
            return self.create_user(login, password_hash, role)

    def user(self, user_id: str) -> User | None:
        return self._user(self._one("SELECT * FROM users WHERE id = ?", user_id))

    def user_by_login(self, login: str) -> User | None:
        return self._user(self._one("SELECT * FROM users WHERE login = ?", login))

    def users(self) -> list[User]:
        if rust is not None:
            return rust.storage.users(self)
        return [self._user(row) for row in self._all("SELECT * FROM users ORDER BY login")]

    def set_password(self, user_id: str, password_hash: str, *,
                     expected_hash: str | None = None, session_hash: str | None = None) -> bool:
        """Новый хэш и закрытие сессий — одной транзакцией: и для другого соединения (команда cleaner user)
        нет мгновения, когда пароль уже новый, а сессии по старому ещё действуют. Пароль — у локальных учёток."""
        if (expected_hash is None) != (session_hash is None):
            raise ValueError("expected_hash и session_hash указываются вместе")
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.set_password(self.conn, user_id, password_hash, expected_hash, session_hash)
            sql = "UPDATE users SET password_hash = ? WHERE id = ? AND auth_source = 'local'"
            params = [password_hash, user_id]
            if expected_hash is not None:
                sql += (" AND disabled = 0 AND password_hash = ? AND EXISTS "
                        "(SELECT 1 FROM sessions WHERE token_hash = ? AND user_id = users.id)")
                params.extend((expected_hash, session_hash))
            changed = self._run(sql, *params) == 1
            if changed:
                self._run("DELETE FROM sessions WHERE user_id = ?", user_id)
            return changed

    def set_role(self, user_id: str, role: str) -> bool:
        """Роль учётной записи; чаты, ключи и сессии остаются (права читаются при каждом запросе). Снять роль с
        последнего активного администратора нельзя: проверка и запись — одним UPDATE, и два администратора,
        снимающие роль друг с друга разом, не оставят службу без администратора. False — записи нет или она
        последний активный администратор."""
        if rust is not None:
            with self.lock:
                return rust.storage.set_role(self.conn, user_id, role)
        return self._run(
            "UPDATE users SET role = ? WHERE id = ? AND (? = 'admin' OR role != 'admin' OR disabled = 1 "
            "OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?))",
            role, user_id, role, user_id,
        ) == 1

    def set_disabled(self, user_id: str, disabled: bool) -> bool:
        """Отключить последнего активного администратора нельзя — по тому же правилу и тем же одним UPDATE, что
        set_role: два администратора, отключающие друг друга разом, или команда cleaner user disable не оставят службу
        без администратора. False — записи нет или она последний активный администратор."""
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.set_disabled(self.conn, user_id, disabled)
            changed = self.conn.execute(
                "UPDATE users SET disabled = ? WHERE id = ? AND (? = 0 OR role != 'admin' OR disabled = 1 "
                "OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?))",
                (int(disabled), user_id, int(disabled), user_id),
            ).rowcount == 1
            if disabled and changed:
                self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        return changed

    def chat_ids(self, user_id: str) -> list[str]:
        """Чаты пользователя без расшифровки названий."""
        return [row["id"] for row in self._all("SELECT id FROM chats WHERE user_id = ? ORDER BY id", user_id)]

    def delete_user(self, user_id: str) -> bool:
        """Удаление отключённой учётной записи, у которой уже нет чатов: их удаляет вызывающий через
        ChatService.delete_chat (задания, кэши, журнал), а каскадом схемы уходят только сессии и ключи доступа.
        Затем контрольная точка с усечением журнала WAL; не вышла — CheckpointBusy, а запись уже удалена.
        False — записи нет, она включена или у неё появились чаты."""
        with self.lock:
            deleted = self._run(
                "DELETE FROM users WHERE id = ? AND disabled = 1 AND NOT EXISTS (SELECT 1 FROM chats WHERE user_id = ?)",
                user_id, user_id,
            ) == 1
        if deleted and self.truncate_wal() == "busy":
            raise CheckpointBusy(user_id)
        return deleted

    def create_session(self, token_hash: str, user_id: str, csrf: str, password_hash: str) -> bool:
        """Сессия — одной записью и только для того хэша пароля, что проверен при входе, у включённой учётной
        записи. Пока Argon2 проверял пароль, его могли сменить, а запись — отключить: сессии они уже закрыли,
        и новая по отозванному паролю не открывается. False — сессии нет."""
        now = self._now()
        if rust is not None:
            with self.lock:
                return rust.storage.create_session(self.conn, token_hash, user_id, csrf, password_hash, now)
        return self._run(
            "INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen_at) SELECT ?, ?, ?, ?, ? "
                "WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND password_hash = ? AND disabled = 0 AND auth_source = 'local')",
            token_hash, user_id, csrf, now, now, user_id, password_hash,
        ) == 1

    @staticmethod
    def _session(row: sqlite3.Row) -> Session:
        if rust is not None:
            return rust.storage.session(row)
        return Session(row["token_hash"], row["user_id"], row["csrf"], row["last_seen_at"], row["created_at"])

    def session(self, token_hash: str) -> Session | None:
        row = self._one("SELECT * FROM sessions WHERE token_hash = ?", token_hash)
        return None if row is None else self._session(row)

    def sessions(self, user_id: str) -> list[Session]:
        """Сессии пользователя, свежие первыми."""
        if rust is not None:
            return rust.storage.sessions(self, user_id)
        return [
            self._session(row)
            for row in self._all("SELECT * FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC, created_at DESC", user_id)
        ]

    def delete_sessions(self, user_id: str) -> int:
        """«Выйти на всех устройствах»: все сессии пользователя; число закрытых."""
        return self._run("DELETE FROM sessions WHERE user_id = ?", user_id)

    def delete_expired_sessions(self, seen_before: str, created_before: str) -> int:
        """Истёкшие сессии всех пользователей — без запросов с seen_before или открытые до created_before
        (простой и срок от входа, web/deps.py). Брошенную сессию браузер больше не пришлёт. Число удалённых."""
        return self._run("DELETE FROM sessions WHERE last_seen_at < ? OR created_at < ?", seen_before, created_before)

    def studio_access(self, issuer: str) -> list[StudioAccess]:
        if rust is not None:
            return rust.storage.studio_access(self, issuer)
        return [StudioAccess(*row) for row in self._all(
            "SELECT a.subject, a.user_id, a.enabled, COALESCE(u.disabled, 0) FROM studio_access a "
            "LEFT JOIN users u ON u.id = a.user_id WHERE a.issuer = ? ORDER BY a.subject", issuer,
        )]

    def studio_key_enabled(self, user_id: str, issuer: str | None) -> bool:
        return bool(issuer) and self._one(
            "SELECT 1 FROM studio_access WHERE user_id = ? AND enabled = 1 AND issuer = ?", user_id, issuer,
        ) is not None

    def set_studio_access(self, issuer: str, subject: str, enabled: bool) -> bool:
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.set_studio_access(self.conn, issuer, subject, enabled)
            changed = self._run(
                "UPDATE studio_access SET enabled = ? WHERE issuer = ? AND subject = ?",
                int(enabled), issuer, subject,
            )
            if changed and not enabled:
                self._run("DELETE FROM sessions WHERE token_hash IN (SELECT token_hash FROM studio_sessions "
                          "WHERE issuer = ? AND subject = ?)", issuer, subject)
            return bool(changed)

    def consume_studio_flow(self, state_hash: str, expires_at: str) -> bool:
        """Запоминаем использованный браузером state до конца его срока, в том числе при отказе в доступе."""
        with self.lock, transaction(self.conn):
            now = self._now()
            if rust is not None:
                return rust.storage.consume_studio_flow(self.conn, state_hash, expires_at, now)
            self._run("DELETE FROM studio_completed_flows WHERE expires_at <= ?", now)
            return self._run(
                "INSERT OR IGNORE INTO studio_completed_flows(state_hash, expires_at) SELECT ?, ? WHERE ? > ?",
                state_hash, expires_at, expires_at, now,
            ) == 1

    def create_studio_session(
        self, issuer: str, subject: str, login: str, token_hash: str, csrf: str, access_token: str,
    ) -> str | None:
        """Сессия и создание отдельного профиля по подтверждённому идентификатору Студии — одной транзакцией."""
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.create_studio_session(self, issuer, subject, login, token_hash, csrf, access_token)
            user_id = self._studio_user(issuer, subject, login)
            if user_id is None:
                return None
            now = self._now()
            self._run("INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
                      token_hash, user_id, csrf, now, now)
            encrypted = self._enc(self.global_key, access_token, f"studio_sessions.access_token:{token_hash}")
            self._run("INSERT INTO studio_sessions VALUES (?, ?, ?, ?, ?)", token_hash, issuer, subject, encrypted, now)
            return user_id

    def studio_user(self, issuer: str, subject: str, login: str) -> str | None:
        """Same profile and revocation rules as the browser login."""
        with self.lock, transaction(self.conn):
            return self._studio_user(issuer, subject, login)

    def _studio_user(self, issuer: str, subject: str, login: str) -> str | None:
        if rust is not None:
            return rust.storage.studio_user(self, issuer, subject, login)
        access = self._one("SELECT a.user_id, a.enabled, u.disabled, u.auth_source FROM studio_access a "
                           "LEFT JOIN users u ON u.id = a.user_id WHERE a.issuer = ? AND a.subject = ?", issuer, subject)
        if access is not None:
            if not access["enabled"]:
                return None
            if access["user_id"] is not None:
                return access["user_id"] if not access["disabled"] and access["auth_source"] == "studio" else None
        if not login or any(user.login.strip().lower() == login.strip().lower() for user in self.users()):
            login = "studio-" + uuid.uuid4().hex
        user_id = self.create_user(login, "", "user", auth_source="studio")
        self._run("INSERT INTO studio_access (issuer, subject, user_id) VALUES (?, ?, ?) "
                  "ON CONFLICT (issuer, subject) DO UPDATE SET user_id = excluded.user_id", issuer, subject, user_id)
        return user_id

    def studio_session(self, token_hash: str) -> StudioSession | None:
        row = self._one("SELECT issuer, subject, checked_at, access_token_enc FROM studio_sessions WHERE token_hash = ?",
                        token_hash)
        return StudioSession(*row) if row is not None else None

    def studio_session_token(self, token_hash: str, session: StudioSession) -> str:
        return self._dec(self.global_key, session.access_token_enc, f"studio_sessions.access_token:{token_hash}")

    def checked_studio_session(self, token_hash: str) -> bool:
        return self._run("UPDATE studio_sessions SET checked_at = ? WHERE token_hash = ?", self._now(), token_hash) == 1

    def touch_session(self, token_hash: str) -> None:
        self._run("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", self._now(), token_hash)

    def delete_session(self, token_hash: str) -> None:
        self._run("DELETE FROM sessions WHERE token_hash = ?", token_hash)

    # --- чаты и их элементы --------------------------------------------------

    def _dek(self, chat_id: str) -> bytes:
        if rust is not None:
            with self.lock:
                return rust.storage.chat_key(self.conn, self.master, chat_id)
        row = self._one("SELECT dek_wrapped FROM chats WHERE id = ?", chat_id)
        if row is None:
            raise KeyError(chat_id)
        return crypto.unseal(self.master, row["dek_wrapped"], f"chat-dek:{chat_id}")

    def create_chat(self, user_id: str, title: str, label_style: str | None = None, kind: str = "chat",
                    *, chat_id: str | None = None, created_at: datetime | None = None) -> str:
        """kind="agent" — чат шлюза, kind="client" — контекст ключа Studio: состояние в режиме написаний (спецификация
        2026-10-28, 6.3, 11). Без label_style — вид метки из настройки администратора (FR-5.10); чат хранит его в состоянии."""
        chat_id = chat_id or uuid.uuid4().hex
        state = ChatState(chat_id=chat_id, net_key=os.urandom(32), label_style=label_style or self.label_style(),
                          written=kind in ("agent", "client"))
        now = self._now() if created_at is None else created_at.isoformat(timespec="seconds")
        if rust is not None:
            with self.lock:
                rust.storage.create_chat(self.conn, self.master, chat_id, user_id, title, state_to_json(state), (now, kind))
            return chat_id
        dek = crypto.new_key()
        self._run(
            "INSERT INTO chats(id, user_id, title_enc, dek_wrapped, state_enc, version, created_at, updated_at, kind) "
            "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)",
            chat_id, user_id,
            self._enc(dek, title, f"chats.title:{chat_id}"),
            crypto.seal(self.master, dek, f"chat-dek:{chat_id}"),
            crypto.seal(dek, state_to_json(state), f"chats.state:{chat_id}"),
            now, now, kind,
        )
        return chat_id

    _CHAT_COLUMNS = "id, user_id, title_enc, dek_wrapped, updated_at, kind, created_at"

    def _chat(self, row: sqlite3.Row) -> Chat:
        if rust is not None:
            return rust.storage.chat(self.master, row)
        dek = crypto.unseal(self.master, row["dek_wrapped"], f"chat-dek:{row['id']}")
        title = self._dec(dek, row["title_enc"], f"chats.title:{row['id']}")
        return Chat(row["id"], row["user_id"], title, row["updated_at"], row["kind"], row["created_at"])

    def chat(self, chat_id: str) -> Chat | None:
        row = self._one(f"SELECT {self._CHAT_COLUMNS} FROM chats WHERE id = ?", chat_id)
        return None if row is None else self._chat(row)

    def chats(self, user_id: str, skip_kind: str = "", *, only_kind: str | tuple[str, ...] | None = None) -> list[Chat]:
        """Ограничения по виду применяются до расшифровки заголовков."""
        if rust is not None:
            return rust.storage.chats(self, user_id, skip_kind, only_kind)
        kinds = only_kind if isinstance(only_kind, tuple) else (skip_kind if only_kind is None else only_kind,)
        match_kind = f"kind IN ({', '.join('?' for _ in kinds)})" if only_kind is not None else "kind != ?"
        rows = self._all(
            f"SELECT {self._CHAT_COLUMNS} FROM chats WHERE user_id = ? AND {match_kind} ORDER BY updated_at DESC, id",
            user_id, *kinds,
        )
        return [self._chat(row) for row in rows]

    def chat_count(self, user_id: str, kind: str) -> int:
        return self._one("SELECT COUNT(*) AS n FROM chats WHERE user_id = ? AND kind = ?", user_id, kind)["n"]

    def item_states(self, user_id: str) -> dict[str, list[tuple[str, str, bool]]]:
        """Для списка чатов: вид, состояние и отметка «проверено» каждого элемента чатов владельца — без расшифровки
        и без текстов. Чат -> [(kind, status, reviewed)] в порядке элементов."""
        if rust is not None:
            return rust.storage.item_states(self, user_id)
        rows = self._all(
            "SELECT i.chat_id, i.kind, CASE WHEN json_extract(i.meta,'$.aborted') THEN 'failed' ELSE i.status END status, "
            "i.reviewed_at IS NOT NULL AS reviewed FROM items i JOIN chats c ON c.id = i.chat_id "
            "WHERE c.user_id = ? AND i.excluded = 0 ORDER BY i.chat_id, i.seq",
            user_id,
        )
        states: dict[str, list[tuple[str, str, bool]]] = {}
        for row in rows:
            states.setdefault(row["chat_id"], []).append((row["kind"], row["status"], bool(row["reviewed"])))
        return states

    def rename_chat(self, chat_id: str, title: str) -> None:
        if rust is not None:
            with self.lock:
                return rust.storage.rename_chat(self.conn, self._dek(chat_id), chat_id, title, self._now())
        self._run(
            "UPDATE chats SET title_enc = ?, updated_at = ? WHERE id = ?",
            self._enc(self._dek(chat_id), title, f"chats.title:{chat_id}"), self._now(), chat_id,
        )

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
            if rust is not None:
                if examples:
                    self._gold_overview = None
                rust.storage.remove_chat_rows(self.conn, self.global_key, chat_id, examples, bool(gold))
                return len(examples)
            if gold and examples:
                self._gold_overview = None
                self.conn.executemany("DELETE FROM gold WHERE id = ?", ((example,) for example in examples))
            elif examples:
                self._gold_overview = None
                for example, meta in examples.items():
                    meta["chat"] = None  # Explicitly detached. Keep source for independent splits.
                    meta.pop("item", None)
                    self.conn.execute("UPDATE gold SET metadata_enc = ? WHERE id = ?", (
                        self._enc(self.global_key, json.dumps(meta), f"gold.metadata:{example}"), example,
                    ))
            self.conn.execute("DELETE FROM chats WHERE id = ?", (chat_id,))
        return len(examples)

    def finish_deletion(self, chat_id: str, count: int) -> str:
        self._forget_chat(chat_id)
        wal = self.truncate_wal()
        if wal == "busy":
            raise CheckpointBusy(chat_id, gold_count=count)
        return wal

    def chat_version(self, chat_id: str) -> int:
        """Версия состояния без расшифровки: по ней шлюз узнаёт, годится ли состояние, которое он держит в памяти."""
        row = self._one("SELECT version FROM chats WHERE id = ?", chat_id)
        if row is None:
            raise KeyError(chat_id)
        return row["version"]

    def chat_secret(self, chat_id: str) -> bytes:
        """Ключ отпечатков блоков журнала отправленного — выведен из ключа чата (спецификация 2026-10-28, 7.2)."""
        return ledger.chat_secret(self._dek(chat_id))

    def load_state(self, chat_id: str) -> tuple[ChatState, int]:
        with self.lock:
            if rust is not None:
                return rust.storage.load_state(self.conn, self.master, chat_id)
            row = self._one("SELECT state_enc, version FROM chats WHERE id = ?", chat_id)
            if row is None:
                raise KeyError(chat_id)
            raw = crypto.unseal(self._dek(chat_id), row["state_enc"], f"chats.state:{chat_id}")
            state = state_from_json(raw)
            legacy = {key for key, types in state.surrogate_held.items() if types is None}
            if legacy:
                held: dict[str, set[EntityType]] = {}
                for item in self._all("SELECT spans FROM items WHERE chat_id = ? AND kind = 'input'", chat_id):
                    for span in json.loads(item["spans"]):
                        key = span.get("surrogate")
                        if key in legacy:
                            held.setdefault(key, set()).update(map(EntityType, span.get("held", ())))
                state.surrogate_held.update((key, tuple(sorted(types, key=str))) for key, types in held.items())
            return state, row["version"]

    # --- отмена последней правки (раздел 14) -------------------------------------------

    def save_undo(self, chat_id: str, before: bytes, version: int, action: str) -> bool:
        """Снимок состояния до правки (запись state_to_json) — под ключом чата, как само состояние (SEC-4). Пишется,
        только если версия чата та, что дала правка: успела другая запись — снимка нет, отменять нечего."""
        if rust is not None:
            with self.lock:
                return rust.storage.save_undo(self.conn, self._dek(chat_id), chat_id, before, version, action)
        sealed = crypto.seal(self._dek(chat_id), before, f"chats.undo:{chat_id}")
        return self._run(
            "UPDATE chats SET undo_enc = ?, undo_action = ?, undo_version = ? WHERE id = ? AND version = ?",
            sealed, action, version, chat_id, version,
        ) == 1

    def undo_action(self, chat_id: str) -> tuple[str, int] | None:
        """Вид правки, которую можно отменить, и версия чата, к которой относится снимок; None — отменять нечего.
        Снимок действует, только пока версия чата та, что дала правка (без расшифровки — для кнопки на странице)."""
        row = self._one("SELECT undo_action, undo_version, version FROM chats WHERE id = ? AND undo_enc IS NOT NULL", chat_id)
        if row is None or row["undo_version"] != row["version"]:
            return None
        return row["undo_action"], row["version"]

    def undo_snapshot(self, chat_id: str) -> tuple[ChatState, str, int, int] | None:
        """Снимок до правки, её вид, версия чата, которую дала правка, и нынешняя версия: снимок действует, только
        пока они равны. None — снимка нет."""
        with self.lock:
            if rust is not None:
                return rust.storage.undo_snapshot(self.conn, self.master, chat_id)
            row = self._one("SELECT undo_enc, undo_action, undo_version, version FROM chats WHERE id = ?", chat_id)
            if row is None:
                raise KeyError(chat_id)
            if row["undo_enc"] is None:
                return None
            raw = crypto.unseal(self._dek(chat_id), row["undo_enc"], f"chats.undo:{chat_id}")
            return state_from_json(raw), row["undo_action"], row["undo_version"], row["version"]

    def clear_undo(self, chat_id: str, undo_version: int) -> None:
        self._run("UPDATE chats SET undo_enc = NULL, undo_action = NULL, undo_version = NULL "
                  "WHERE id = ? AND undo_version = ?", chat_id, undo_version)

    def _item(self, row: sqlite3.Row, key: bytes) -> Item:
        if rust is not None:
            return rust.storage.item(key, row)
        sanitized = row["sanitized_enc"]
        return Item(
            id=row["id"], seq=row["seq"], kind=row["kind"],
            original=self._dec(key, row["original_enc"], f"items.original:{row['id']}"),
            sanitized=None if sanitized is None else self._dec(key, sanitized, f"items.sanitized:{row['id']}"),
            spans=json.loads(row["spans"]), notices=json.loads(row["notices"]), exposed=json.loads(row["exposed"]),
            created_at=row["created_at"], source=row["source"], status=row["status"], meta=json.loads(row["meta"]),
            model_spans=json.loads(row["model_spans"]), risk_status=row["risk_status"], reviewed_at=row["reviewed_at"] or "",
            excluded=bool(row["excluded"]),
        )

    def running_answers(self, chat_id: str) -> list[str]:
        return [row["id"] for row in self._all(
            "SELECT id FROM items WHERE chat_id = ? AND kind = 'answer' AND source IN ('api', 'local') "
            "AND status IN ('queued', 'running')", chat_id,
        )]

    def items(self, chat_id: str) -> list[Item]:
        with self.lock:
            key = self._dek(chat_id)
            if rust is not None:
                return rust.storage.items(self.conn, key, chat_id)
            return [self._item(row, key) for row in self._all("SELECT * FROM items WHERE chat_id = ? ORDER BY seq", chat_id)]

    def item(self, chat_id: str, item_id: str) -> Item | None:
        with self.lock:
            row = self._one("SELECT * FROM items WHERE id = ? AND chat_id = ?", item_id, chat_id)
            return None if row is None else self._item(row, self._dek(chat_id))

    def next_ready_input(self, chat_id: str, seq: int) -> str:
        row = self._one(
            "SELECT id FROM items WHERE chat_id = ? AND seq > ? AND kind = 'input' AND status = 'done' "
            "ORDER BY seq LIMIT 1", chat_id, seq,
        )
        return row[0] if row else ""

    def item_status(self, chat_id: str, item_id: str) -> str | None:
        """Опрос задания без чтения и расшифровки оригинала и результата."""
        row = self._one("SELECT status FROM items WHERE id = ? AND chat_id = ?", item_id, chat_id)
        return None if row is None else row["status"]

    def accepted_request(self, chat_id: str, receipt_hash: str, *, source: str = "api") -> tuple[str, str] | None:
        row = self._one(
            "SELECT id, status FROM items WHERE chat_id = ? AND source = ? AND kind = 'answer' "
            "AND json_extract(meta, '$.receipt_hash') = ?", chat_id, source, receipt_hash,
        )
        return None if row is None else (row["id"], row["status"])

    def manual_transfer(self, chat_id: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM manual_transfers WHERE chat_id = ?", chat_id)

    def last_request(self, chat_id: str) -> dict[int, str] | None:
        with self.lock:
            if rust is not None:
                return rust.storage.last_request(self.conn, self.master, chat_id)
            row = self._one("SELECT last_request_enc FROM chats WHERE id = ?", chat_id)
            if row is None or row[0] is None:
                return None
            data = self._dec(self._dek(chat_id), row[0], f"chats.last_request:{chat_id}")
            return {int(seq): text for seq, text in json.loads(data).items()}

    def remember_request(self, chat_id: str, elements: dict[int, str]) -> None:
        with self.lock:
            if rust is not None:
                return rust.storage.remember_request(self.conn, self.master, chat_id, elements)
            if self._one("SELECT 1 FROM chats WHERE id = ?", chat_id) is not None:
                blob = self._enc(self._dek(chat_id), json.dumps(elements, ensure_ascii=False), f"chats.last_request:{chat_id}")
                self._run("UPDATE chats SET last_request_enc = ? WHERE id = ?", blob, chat_id)

    def manual_digest(self, chat_id: str, digest: str) -> str:
        if rust is not None:
            return rust.storage.manual_digest(self._dek(chat_id), digest.encode("ascii"))
        mac = hmac.new(self.chat_secret(chat_id), b"manual-transfer\0" + digest.encode("ascii"), hashlib.sha256)
        return "v1:" + mac.hexdigest()

    def _protect_manual_digests(self) -> None:
        sql = "SELECT chat_id, digest FROM manual_transfers WHERE digest NOT GLOB 'v1:*'"
        if self._one(sql + " LIMIT 1") is None:
            return
        with self.lock, transaction(self.conn):
            if rust is not None:
                rust.storage.protect_manual_digests(self.conn, self.master)
            else:
                for row in self.conn.execute(sql).fetchall():
                    chat_id = row["chat_id"]
                    self.conn.execute("UPDATE manual_transfers SET digest = ? WHERE chat_id = ?",
                                      (self.manual_digest(chat_id, row["digest"]), chat_id))
        self.truncate_wal()

    def studio_manual_cleanup(self, chat_id: str) -> str | None:
        row = self._one("SELECT digest FROM studio_manual_cleanup WHERE chat_id = ?", chat_id)
        return row["digest"] if row else None

    def studio_manual_owner(self, chat_id: str, digest: str) -> str | None:
        row = self._one(
            "SELECT c.user_id, m.digest FROM studio_manual_cleanup m JOIN chats c ON c.id = m.chat_id "
            "WHERE c.id = ? AND c.kind = 'studio_manual'", chat_id,
        )
        if row is None or not hmac.compare_digest(row["digest"], digest):
            return None
        return row["user_id"]

    def save_studio_manual_cleanup(self, chat_id: str, digest: str) -> None:
        self._run("INSERT INTO studio_manual_cleanup (chat_id, digest) VALUES (?, ?)", chat_id, digest)

    def save_manual_transfer(self, chat_id: str, transfer_id: str, digest: str, count: int, state: ChatState) -> None:
        with self.lock:
            if rust is not None:
                return rust.storage.save_manual_transfer(self.conn, self._dek(chat_id), chat_id, transfer_id,
                                                         digest.encode("ascii"), count, state_to_json(state))
            encrypted = crypto.seal(self._dek(chat_id), state_to_json(state), f"manual-transfer:{chat_id}:{transfer_id}")
            self._run("INSERT INTO manual_transfers VALUES (?, ?, ?, ?, ?)",
                      chat_id, transfer_id, self.manual_digest(chat_id, digest), encrypted, count)

    def manual_transfer_state(self, chat_id: str, transfer: sqlite3.Row) -> ChatState:
        with self.lock:
            if rust is not None:
                return rust.storage.manual_transfer_state(self._dek(chat_id), chat_id, transfer)
            return state_from_json(crypto.unseal(self._dek(chat_id), transfer["state_enc"],
                                                f"manual-transfer:{chat_id}:{transfer['id']}"))

    def consume_manual_transfer(self, chat_id: str, transfer_id: str) -> bool:
        return bool(self._run("DELETE FROM manual_transfers WHERE chat_id = ? AND id = ?", chat_id, transfer_id))

    def _insert_item(self, key: bytes, chat_id: str, item: Item, seq: int, now: str) -> None:
        self.conn.execute(
            "INSERT INTO items(id, chat_id, seq, kind, original_enc, sanitized_enc, spans, notices, exposed, created_at, "
            "source, status, meta, model_spans) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                item.id, chat_id, seq, item.kind,
                self._enc(key, item.original, f"items.original:{item.id}"),
                None if item.sanitized is None else self._enc(key, item.sanitized, f"items.sanitized:{item.id}"),
                json.dumps(item.spans), json.dumps(item.notices), json.dumps(item.exposed), now,
                item.source, item.status, json.dumps(item.meta, ensure_ascii=False), json.dumps(item.model_spans),
            ),
        )

    def add_item(self, chat_id: str, item: Item, *, validate: Callable[[], None] | None = None) -> Item:
        """Элемент в очередь фоновой обработки: состояние чата не меняется. Возвращается с номером."""
        now = self._now()
        with self.lock, transaction(self.conn):
            key = self._dek(chat_id)
            if validate is not None:
                validate()
            if rust is not None:
                seq = rust.enqueue_item(self.conn, key, chat_id, item, now)
            else:
                seq = self.conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM items WHERE chat_id = ?", (chat_id,)
                ).fetchone()[0]
                self._insert_item(key, chat_id, item, seq, now)
                self.conn.execute("UPDATE chats SET updated_at = ? WHERE id = ?", (now, chat_id))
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
            if rust is not None:
                if not rust.commit_chat(self.conn, key, chat_id, state_to_json(state), version, now,
                                        (new_items, updated_items, ledger)):
                    raise StaleState(chat_id)
                return
            cursor = self.conn.execute(
                "UPDATE chats SET state_enc = ?, version = version + 1, updated_at = ?, "
                "undo_enc = NULL, undo_action = NULL, undo_version = NULL WHERE id = ? AND version = ?",
                (crypto.seal(key, state_to_json(state), f"chats.state:{chat_id}"), now, chat_id, version),
            )
            if cursor.rowcount != 1:
                raise StaleState(chat_id)
            self._insert_ledger(key, ledger, now)
            seq = self.conn.execute("SELECT COALESCE(MAX(seq), 0) FROM items WHERE chat_id = ?", (chat_id,)).fetchone()[0]
            for item in new_items:
                seq += 1
                self._insert_item(key, chat_id, item, seq, now)
            for item in updated_items:
                row = self.conn.execute(
                    "SELECT sanitized_enc FROM items WHERE id = ? AND chat_id = ?", (item.id, chat_id)
                ).fetchone()
                sealed = row["sanitized_enc"] if row else None
                before = None if sealed is None else self._dec(key, sealed, f"items.sanitized:{item.id}")
                if before != item.sanitized:
                    self.conn.execute(
                        "UPDATE items SET risk_enc = NULL, risk_status = '', risk_job = NULL, reviewed_at = NULL "
                        "WHERE id = ? AND chat_id = ?",
                        (item.id, chat_id),
                    )
                self.conn.execute(
                    "UPDATE items SET original_enc = ?, sanitized_enc = ?, spans = ?, notices = ?, exposed = ?, "
                    "status = ?, meta = ?, model_spans = ? WHERE id = ? AND chat_id = ?",
                    (
                        self._enc(key, item.original, f"items.original:{item.id}"),
                        None if item.sanitized is None else self._enc(key, item.sanitized, f"items.sanitized:{item.id}"),
                        json.dumps(item.spans), json.dumps(item.notices), json.dumps(item.exposed),
                        item.status, json.dumps(item.meta, ensure_ascii=False), json.dumps(item.model_spans),
                        item.id, chat_id,
                    ),
                )

    # --- обработка элементов (раздел 14) ------------------------------------------

    def _update_meta(self, chat_id: str, item_id: str, change, status: str | None = None) -> None:
        # Одно соединение защищено lock; meta и status сохраняются атомарно одним UPDATE.
        with self.lock:
            row = self.conn.execute(
                "SELECT meta, status FROM items WHERE id = ? AND chat_id = ?", (item_id, chat_id)
            ).fetchone()
            if row is None:
                raise KeyError(item_id)
            meta = json.loads(row["meta"])
            change(meta)
            self.conn.execute(
                "UPDATE items SET meta = ?, status = ? WHERE id = ?",
                (json.dumps(meta, ensure_ascii=False), status or row["status"], item_id),
            )

    def set_item_status(self, chat_id: str, item_id: str, status: str, error: str | None = None, *, cancelled=False) -> None:
        """Состояние обработки. error — причина отказа для пользователя, без его данных (FR-2.9)."""
        if rust is not None:
            with self.lock:
                return rust.storage.update_meta(self.conn, chat_id, item_id, status, error, cancelled, None)

        def change(meta: dict) -> None:
            meta.pop("progress", None)
            meta.pop("error", None)
            meta.pop("retry_cancelled", None)
            if cancelled:
                meta["retry_cancelled"] = True
            if error is not None:
                meta["error"] = error

        self._update_meta(chat_id, item_id, change, status)

    def recent_batches(self, user_id: str, batch: str | None = None) -> list:
        return self._all(
            """WITH files AS (
                 SELECT i.chat_id, i.id, i.status, json_extract(i.meta, '$.error') AS error,
                        json_extract(i.meta, '$.batch') AS batch, json_extract(i.meta, '$.position') AS position,
                        i.created_at, i.rowid AS ord
                 FROM items i JOIN chats c ON c.id = i.chat_id
                 WHERE c.user_id = ? AND i.source = 'file' AND json_extract(i.meta, '$.batch') IS NOT NULL
               ), recent AS (
                 SELECT batch FROM files WHERE (? IS NULL OR batch = ?)
                 GROUP BY batch ORDER BY max(created_at) DESC, max(ord) DESC LIMIT 100
               )
               SELECT files.* FROM files JOIN recent USING (batch) ORDER BY created_at DESC, ord DESC""",
            user_id, batch, batch,
        )

    def queue_item(self, chat_id: str, item_id: str) -> bool:
        """Готовый или отказавший входной текст — снова в очередь, одним UPDATE. False — он уже в очереди
        или в работе: двойное нажатие «Повторить» не запускает модели дважды. Причина и ход стираются."""
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.queue_item(self.conn, chat_id, item_id)
            queued = self._run(
                "UPDATE items SET status = 'queued', meta = json_remove(meta, '$.error', '$.progress') "
                "WHERE id = ? AND chat_id = ? AND kind = 'input' AND status IN ('done', 'failed')",
                item_id, chat_id,
            ) == 1
            if queued:
                self._run("UPDATE chats SET version = version + 1, undo_enc = NULL, undo_action = NULL, "
                          "undo_version = NULL WHERE id = ?", chat_id)
            return queued

    def set_item_progress(self, chat_id: str, item_id: str, progress: str) -> None:
        """Ход долгой обработки, например «3/12» страниц распознавания (NFR-4)."""
        if rust is not None:
            with self.lock:
                return rust.storage.update_meta(self.conn, chat_id, item_id, None, None, False, progress)
        self._update_meta(chat_id, item_id, lambda meta: meta.update(progress=progress))

    def set_item_original(self, chat_id: str, item_id: str, text: str, meta: dict) -> None:
        """Текст, извлечённый из файла, — сразу, до очистки: при сбое очистки его можно очистить заново."""
        with self.lock:
            if rust is not None:
                return rust.storage.set_original(self.conn, self._dek(chat_id), chat_id, item_id, text, meta, None)
            sealed = self._enc(self._dek(chat_id), text, f"items.original:{item_id}")
            changed = self._run(
                "UPDATE items SET original_enc = ?, meta = ? WHERE id = ? AND chat_id = ?",
                sealed, json.dumps(meta, ensure_ascii=False), item_id, chat_id,
            )
        if changed != 1:
            raise KeyError(item_id)

    def finish_answer(self, chat_id: str, item_id: str, text: str, status: str, meta: dict) -> None:
        """Ответ модели по окончании потока: текст, как получен, состояние и meta — одной записью."""
        with self.lock:
            if rust is not None:
                return rust.storage.set_original(self.conn, self._dek(chat_id), chat_id, item_id, text, meta, status)
            sealed = self._enc(self._dek(chat_id), text, f"items.original:{item_id}")
            changed = self._run(
                "UPDATE items SET original_enc = ?, status = ?, meta = ? WHERE id = ? AND chat_id = ?",
                sealed, status, json.dumps(meta, ensure_ascii=False), item_id, chat_id,
            )
        if changed != 1:
            raise KeyError(item_id)

    def fail_interrupted(self, reason: str, file_reason: str | None = None) -> int:
        """При старте службы: обработка, прерванная остановкой, — отказ с причиной (NFR-6). Число таких элементов.
        file_reason — у файла, текст которого ещё не извлечён (в meta нет kind, его пишет set_item_original): файл
        не хранится, и запустить обработку ещё раз нельзя."""
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.fail_interrupted(self.conn, reason, file_reason)
            rows = self.conn.execute("SELECT id, source, meta FROM items WHERE status IN ('queued', 'running')").fetchall()
            for row in rows:
                meta = json.loads(row["meta"])
                meta.pop("progress", None)
                unread = file_reason is not None and row["source"] == "file" and "kind" not in meta
                meta["error"] = file_reason if unread else reason
                self.conn.execute(
                    "UPDATE items SET status = 'failed', meta = ? WHERE id = ?",
                    (json.dumps(meta, ensure_ascii=False), row["id"]),
                )
            # Своё состояние, а не failed: экран говорит «прервана, запустите ещё раз», а не «модель недоступна».
            self.conn.execute(
                "UPDATE items SET risk_status = 'interrupted', risk_job = NULL WHERE risk_status IN ('queued', 'running')"
            )
        return len(rows)

    def queue_risk(self, chat_id: str, item_id: str, current: tuple[str, ...]) -> str | None:
        """Проверка риска — в очередь из состояний current с новым заданием, одним UPDATE; None — её уже
        поставили: двойное нажатие не запускает модель дважды. Задание сверяют все её дальнейшие переходы."""
        job = uuid.uuid4().hex
        if rust is not None:
            with self.lock:
                return job if rust.storage.risk_transition(self.conn, chat_id, item_id, job, current, None) else None
        marks = ", ".join("?" * len(current))
        changed = self._run(
            f"UPDATE items SET risk_status = 'queued', risk_job = ? WHERE id = ? AND chat_id = ? AND risk_status IN ({marks})",
            job, item_id, chat_id, *current,
        )
        return job if changed == 1 else None

    def set_item_risk_status(self, chat_id: str, item_id: str, job: str, status: str, current: tuple[str, ...]) -> bool:
        """Переход проверки риска — только своего задания и из состояний current, одним UPDATE; False — перехода
        не было. Проверку, которую отменила смена очищенного текста (commit_chat), задание не продолжает, а
        отказ прежнего задания не ложится на новую проверку того же элемента."""
        if rust is not None:
            with self.lock:
                return rust.storage.risk_transition(self.conn, chat_id, item_id, job, current, status)
        marks = ", ".join("?" * len(current))
        return self._run(
            f"UPDATE items SET risk_status = ? WHERE id = ? AND chat_id = ? AND risk_job = ? AND risk_status IN ({marks})",
            status, item_id, chat_id, job, *current,
        ) == 1

    def set_item_risk(self, chat_id: str, item_id: str, job: str, sanitized: str | None, risk: dict) -> bool:
        """Догадки локальной модели: верная догадка — это оригинал, поэтому они зашифрованы (FR-9.3).

        Записываются, только пока идёт это задание и очищенный текст тот, что видела модель (sanitized); False —
        проверку отменила смена текста, её место заняла новая или чат удалён. Задание стирает commit_chat — он
        один меняет очищенный текст; сверка самого текста — на случай записи мимо него."""
        with self.lock:
            if rust is not None:
                return rust.storage.set_item_risk(self, chat_id, item_id, job, sanitized, risk)
            key = self._dek(chat_id)
            sealed = self._enc(key, json.dumps(risk, ensure_ascii=False), f"items.risk:{item_id}")
            row = self.conn.execute(
                "SELECT sanitized_enc FROM items WHERE id = ? AND chat_id = ? AND risk_job = ? AND risk_status = 'running'",
                (item_id, chat_id, job),
            ).fetchone()
            if row is None:
                return False
            current = None if row["sanitized_enc"] is None else self._dec(key, row["sanitized_enc"], f"items.sanitized:{item_id}")
            if current != sanitized:
                return False
            return self._run(
                "UPDATE items SET risk_enc = ?, risk_status = 'done' WHERE id = ? AND chat_id = ? "
                "AND risk_job = ? AND risk_status = 'running' AND sanitized_enc IS ?",
                sealed, item_id, chat_id, job, row["sanitized_enc"],
            ) == 1

    def mark_reviewed(self, chat_id: str, item_id: str, digest: str) -> bool:
        """Отметка «проверено пользователем» — только готовому входному тексту и только тому очищенному тексту,
        который пользователь видел (digest — sha256 показанного): если текст сменили, пока страница была открыта,
        отмечать нечего. False — отметки нет. Снимает её commit_chat при смене очищенного текста."""
        with self.lock:
            if rust is not None:
                return rust.storage.mark_reviewed(self, chat_id, item_id, digest)
            key = self._dek(chat_id)
            row = self.conn.execute(
                "SELECT sanitized_enc FROM items WHERE id = ? AND chat_id = ? AND kind = 'input' AND status = 'done'",
                (item_id, chat_id),
            ).fetchone()
            if row is None or row["sanitized_enc"] is None:
                return False
            current = self._dec(key, row["sanitized_enc"], f"items.sanitized:{item_id}")
            if hashlib.sha256(current.encode("utf-8")).hexdigest() != digest:
                return False
            return self._run(
                "UPDATE items SET reviewed_at = ? WHERE id = ? AND chat_id = ? "
                "AND kind = 'input' AND status = 'done' AND sanitized_enc = ?",
                self._now(), item_id, chat_id, row["sanitized_enc"],
            ) == 1

    # --- элементы, исключённые из запросов облачной модели (раздел 10.1) --------------

    def excluded_seqs(self, chat_id: str) -> frozenset[int]:
        """Номера элементов, которые пользователь исключил из запросов: без расшифровки, для состава по умолчанию."""
        return frozenset(row["seq"] for row in self._all("SELECT seq FROM items WHERE chat_id = ? AND excluded = 1", chat_id))

    def set_item_excluded(self, chat_id: str, item_id: str, excluded: bool) -> bool:
        """Отметка «не входит в запросы» у одного элемента; False — элемента нет."""
        return self._run("UPDATE items SET excluded = ? WHERE id = ? AND chat_id = ?", int(excluded), item_id, chat_id) == 1

    def set_excluded(self, chat_id: str, shown: Iterable[int], excluded: Iterable[int]) -> None:
        """Выбор «Состава запроса»: у показанных номеров (shown) отметка ставится исключённым и снимается с остальных;
        у непоказанных элементов не меняется. Пишутся только номера элементов чата: форма может прислать сколько угодно
        чужих номеров, и по UPDATE на каждый держали бы общий замок секунды."""
        shown, excluded = set(shown), set(excluded)
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.set_excluded(self.conn, chat_id, shown, excluded)
            seqs = {row["seq"] for row in self.conn.execute("SELECT seq FROM items WHERE chat_id = ?", (chat_id,))}
            for seq in shown & seqs:
                self.conn.execute(
                    "UPDATE items SET excluded = ? WHERE chat_id = ? AND seq = ?", (int(seq in excluded), chat_id, seq),
                )

    def item_risk(self, chat_id: str, item_id: str) -> dict | None:
        with self.lock:
            if rust is not None:
                return rust.storage.item_risk(self, chat_id, item_id)
            row = self._one("SELECT risk_enc FROM items WHERE id = ? AND chat_id = ?", item_id, chat_id)
            if row is None or row["risk_enc"] is None:
                return None
            return json.loads(self._dec(self._dek(chat_id), row["risk_enc"], f"items.risk:{item_id}"))

    # --- слои 4 и 5 в чате (FR-3.8) -------------------------------------------------

    def chat_layers(self, chat_id: str) -> dict[str, bool]:
        """Только явные решения пользователя в этом чате."""
        row = self._one("SELECT layers, kind FROM chats WHERE id = ?", chat_id)
        if row is None:
            raise KeyError(chat_id)
        if rust is not None:
            return rust.storage.chat_layers(row)
        chosen = {name: bool(value) for name, value in json.loads(row["layers"]).items()}
        if row["kind"].startswith("isolated:"):
            chosen["llm"] = False
        return chosen

    def set_chat_layer(self, chat_id: str, layer: str, enabled: bool) -> None:
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.set_chat_layer(self.conn, chat_id, layer, bool(enabled))
            row = self.conn.execute("SELECT layers FROM chats WHERE id = ?", (chat_id,)).fetchone()
            if row is None:
                raise KeyError(chat_id)
            layers = json.loads(row["layers"]) | {layer: bool(enabled)}
            self.conn.execute("UPDATE chats SET layers = ? WHERE id = ?", (json.dumps(layers), chat_id))

    def layer_defaults(self) -> dict[str, bool]:
        raw = self.setting("layers.default")
        if rust is not None:
            return rust.storage.layer_defaults(DEFAULT_LAYERS, raw)
        stored = json.loads(raw) if raw else {}
        return {name: bool(stored.get(name, default)) for name, default in DEFAULT_LAYERS.items()}

    def set_layer_defaults(self, values: dict[str, bool]) -> None:
        self.set_setting("layers.default", json.dumps({name: bool(values[name]) for name in DEFAULT_LAYERS}))

    def label_style(self) -> str:
        """Вид метки новых чатов (FR-5.10): angle — <ТИП_N>, square — [[ТИП_N]]."""
        return self.setting("labels.style") or "angle"

    def set_label_style(self, style: str) -> None:
        if style not in LABEL_STYLES:
            raise ValueError(style)
        self.set_setting("labels.style", style)

    # --- подключения к облачным моделям (FR-8.1, FR-8.3) --------------------------------

    def _provider(self, row: sqlite3.Row) -> Provider:
        if rust is not None:
            return rust.storage.provider(self.global_key, row)
        return Provider(
            row["id"], row["name"], row["protocol"], row["base_url"], row["auth_style"],
            self._dec(self.global_key, row["api_key_enc"], f"providers.api_key:{row['id']}"),
            tuple(json.loads(row["models"])), row["max_tokens"], json.loads(row["extra_body"]), bool(row["enabled"]),
        )

    def add_provider(self, provider: Provider) -> str:
        provider_id = uuid.uuid4().hex
        if rust is not None:
            with self.lock:
                rust.storage.save_provider(self.conn, self.global_key, provider_id, provider, provider.api_key, self._now())
            return provider_id
        self._run(
            "INSERT INTO providers(id, name, protocol, base_url, auth_style, api_key_enc, models, max_tokens, "
            "extra_body, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            provider_id, provider.name, provider.protocol, provider.base_url, provider.auth_style,
            self._enc(self.global_key, provider.api_key, f"providers.api_key:{provider_id}"),
            json.dumps(list(provider.models), ensure_ascii=False), provider.max_tokens,
            json.dumps(provider.extra_body, ensure_ascii=False), int(provider.enabled), self._now(),
        )
        return provider_id

    def update_provider(self, provider: Provider, api_key: str | None) -> None:
        """api_key None — ключ прежний: после сохранения он в форму не возвращается (FR-8.10)."""
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.save_provider(self.conn, self.global_key, provider.id, provider, api_key, None)
            cursor = self.conn.execute(
                "UPDATE providers SET name = ?, protocol = ?, base_url = ?, auth_style = ?, models = ?, max_tokens = ?, "
                "extra_body = ?, enabled = ? WHERE id = ?",
                (
                    provider.name, provider.protocol, provider.base_url, provider.auth_style,
                    json.dumps(list(provider.models), ensure_ascii=False), provider.max_tokens,
                    json.dumps(provider.extra_body, ensure_ascii=False), int(provider.enabled), provider.id,
                ),
            )
            if cursor.rowcount != 1:
                raise KeyError(provider.id)
            if api_key is not None:
                self.conn.execute(
                    "UPDATE providers SET api_key_enc = ? WHERE id = ?",
                    (self._enc(self.global_key, api_key, f"providers.api_key:{provider.id}"), provider.id),
                )

    def providers(self) -> list[Provider]:
        if rust is not None:
            return rust.storage.providers(self, self.global_key)
        return [self._provider(row) for row in self._all("SELECT * FROM providers ORDER BY name, id")]

    def provider(self, provider_id: str) -> Provider | None:
        row = self._one("SELECT * FROM providers WHERE id = ?", provider_id)
        return None if row is None else self._provider(row)

    def delete_provider(self, provider_id: str) -> bool:
        return self._run("DELETE FROM providers WHERE id = ?", provider_id) == 1

    def provider_usage(self, provider: Provider) -> dict:
        if rust is not None:
            with self.lock:
                return rust.storage.provider_usage(self.conn, provider.id, provider.models)
        chats = Counter(row["model"] for row in self._all("SELECT model FROM chats WHERE provider_id = ?", provider.id))
        keys = [json.loads(row["models"]) for row in self._all(
            "SELECT models FROM api_keys WHERE upstream = ? AND disabled = 0", "provider:" + provider.id)]
        return {"total": (sum(chats.values()), len(keys)),
                "models": {model: (chats[model], sum(not allowed or model in allowed for allowed in keys))
                           for model in provider.models}}

    def chat_provider(self, chat_id: str) -> tuple[str | None, str]:
        """Подключение и модель, выбранные в чате; подключение могли удалить — тогда вызывающий получит None."""
        row = self._one("SELECT provider_id, model FROM chats WHERE id = ?", chat_id)
        if row is None:
            raise KeyError(chat_id)
        return row["provider_id"], row["model"]

    def set_chat_provider(self, chat_id: str, provider_id: str | None, model: str) -> None:
        if self._run("UPDATE chats SET provider_id = ?, model = ? WHERE id = ?", provider_id, model, chat_id) != 1:
            raise KeyError(chat_id)

    # --- ключи доступа программ (FR-13.1) ------------------------------------------

    def _api_key(self, row: sqlite3.Row | None) -> ApiKey | None:
        if row is None:
            return None
        if rust is not None:
            return rust.storage.api_key(self.global_key, row, KEY_LAYERS)
        return ApiKey(
            row["id"], row["user_id"], self._dec(self.global_key, row["name_enc"], f"api_keys.name:{row['id']}"),
            row["tail"], bool(row["disabled"]), row["created_at"], row["last_used_at"] or "",
            row["upstream"], tuple(json.loads(row["models"])), KEY_LAYERS | json.loads(row["layers"]), row["chat_id"], row["agent_epoch"],
            bool(row["hold_secrets"]),
        )

    def add_api_key(
        self, user_id: str, name: str, token_hash: str, tail: str,
        upstream: str | None = None, models: tuple[str, ...] = (), layers: dict[str, bool] | None = None,
        hold_secrets: bool = True,
    ) -> str:
        """Доступ к модели (upstream, models) задаётся при создании и не меняется: другой доступ — новый ключ."""
        key_id = uuid.uuid4().hex
        if rust is not None:
            with self.lock:
                rust.storage.add_api_key(self.conn, self.global_key, (key_id, user_id, name, token_hash, tail),
                                         (upstream, models, layers or KEY_LAYERS, hold_secrets), KEY_LAYERS, self._now())
            return key_id
        self._run(
            "INSERT INTO api_keys(id, user_id, name_enc, token_hash, tail, disabled, created_at, upstream, models, layers, "
            "hold_secrets) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
            key_id, user_id, self._enc(self.global_key, name, f"api_keys.name:{key_id}"), token_hash, tail, self._now(),
            upstream, json.dumps(list(models), ensure_ascii=False),
            json.dumps({name_: bool((layers or KEY_LAYERS).get(name_, False)) for name_ in KEY_LAYERS}), int(hold_secrets),
        )
        return key_id

    def set_key_chat(self, key_id: str, chat_id: str | None) -> None:
        """Текущий чат шлюза ключа; None — следующий новый разговор начнёт новый чат («Начать заново»)."""
        self._run("UPDATE api_keys SET chat_id = ? WHERE id = ?", chat_id, key_id)

    def restart_key_chat(self, key_id: str) -> None:
        """Explicit reset: clients without stable session ids get a new persistent namespace. Identified sessions can
        continue their existing conversation; a new session or X-Cleaner-Conversation-Id starts a separate one."""
        self._run("UPDATE api_keys SET chat_id = NULL, agent_epoch = agent_epoch + 1 WHERE id = ?", key_id)

    def api_key_by_hash(self, token_hash: str) -> ApiKey | None:
        return self._api_key(self._one("SELECT * FROM api_keys WHERE token_hash = ?", token_hash))

    def api_key(self, key_id: str) -> ApiKey | None:
        return self._api_key(self._one("SELECT * FROM api_keys WHERE id = ?", key_id))

    def api_keys(self, user_id: str | None = None) -> list[ApiKey]:
        """Ключи пользователя, None — всех; новые первыми."""
        if rust is not None:
            return rust.storage.api_keys(self, self.global_key, KEY_LAYERS, user_id)
        if user_id is None:
            rows = self._all("SELECT * FROM api_keys ORDER BY created_at DESC, id")
        else:
            rows = self._all("SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, id", user_id)
        return [self._api_key(row) for row in rows]

    def disable_api_key(self, key_id: str) -> bool:
        """Отзыв насовсем: включить отозванный ключ нельзя, выпускается новый."""
        return self._run("UPDATE api_keys SET disabled = 1 WHERE id = ?", key_id) == 1

    def disable_api_keys(self, user_id: str) -> int:
        """Отзыв всех действующих ключей пользователя; число отозванных."""
        return self._run("UPDATE api_keys SET disabled = 1 WHERE user_id = ? AND disabled = 0", user_id)

    def touch_api_key(self, key_id: str) -> None:
        self._run("UPDATE api_keys SET last_used_at = ? WHERE id = ?", self._now(), key_id)

    # --- разговоры агентов и журнал отправленного (спецификация 2026-10-28, 6.3, 7) -------------

    @staticmethod
    def _conversation(row: sqlite3.Row | None) -> Conversation | None:
        if row is None:
            return None
        if rust is not None:
            return rust.storage.conversation(row)
        return Conversation(
            row["id"], row["chat_id"], row["key_id"], row["session"], row["first_seen"], row["last_seen"], row["requests"],
        )

    def _ledger_cutoff(self):
        return (self.clock.now() - timedelta(days=LEDGER_DAYS)).isoformat(timespec="seconds")

    def chat_conversations(self, chat_id: str) -> list[Conversation]:
        """Разговоры чата шлюза — для его страницы; новые первыми."""
        if rust is not None:
            return rust.storage.chat_conversations(self, chat_id, self._ledger_cutoff())
        rows = self._all("SELECT * FROM agent_conversations WHERE chat_id = ? AND last_seen > ? ORDER BY last_seen DESC, id",
                         chat_id, self._ledger_cutoff())
        return [self._conversation(row) for row in rows]

    def agent_conversation_activity(self, user_id: str) -> dict[str, list[tuple[str, str]]]:
        """Чат владельца → пары (ключ, время последнего запроса) действующих разговоров, новые первыми."""
        if rust is not None:
            return rust.storage.conversation_activity(self, user_id, self._ledger_cutoff())
        rows = self._all(
            "SELECT a.chat_id, a.key_id, a.last_seen FROM chats c JOIN agent_conversations a ON a.chat_id = c.id "
            "WHERE c.user_id = ? AND c.kind = 'agent' AND a.last_seen > ? ORDER BY a.last_seen DESC, a.id",
            user_id, self._ledger_cutoff(),
        )
        conversations: dict[str, list[tuple[str, str]]] = {}
        for row in rows:
            conversations.setdefault(row["chat_id"], []).append((row["key_id"], row["last_seen"]))
        return conversations

    def conversation(self, conv_id: str) -> Conversation | None:
        with self.lock:
            if rust is not None:
                return rust.storage.active_conversation(self, conv_id)
            row = self._one("SELECT * FROM agent_conversations WHERE id = ?", conv_id)
            if row and row["last_seen"] <= self._ledger_cutoff():
                self._run("DELETE FROM agent_conversations WHERE id = ? AND last_seen <= ?", conv_id, self._ledger_cutoff())
                self._wal_due = True
                return None
            return self._conversation(row)

    def add_conversation(self, conv_id: str, chat_id: str, key_id: str, session: str) -> Conversation:
        """Новый разговор в чате; уже записанный (параллельный запрос успел первым) остаётся в своём чате."""
        now = self._now()
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.add_conversation(self.conn, conv_id, chat_id, key_id, session, now)
            self.conn.execute(
                "INSERT OR IGNORE INTO agent_conversations(id, chat_id, key_id, session, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (conv_id, chat_id, key_id, session, now, now),
            )
            return self._conversation(
                self.conn.execute("SELECT * FROM agent_conversations WHERE id = ?", (conv_id,)).fetchone()
            )

    def touch_conversation(self, conv_id: str, session: str) -> None:
        """Запрос разговора: время и счётчик; сессия агента записывается первая увиденная — для просмотра."""
        self._run(
            "UPDATE agent_conversations SET last_seen = ?, requests = requests + 1, "
            "session = CASE WHEN session = '' THEN ? ELSE session END WHERE id = ?",
            self._now(), session, conv_id,
        )

    @staticmethod
    def _ledger_aad(column: str, conversation: str, direction: str, digest: str) -> str:
        return f"agent_ledger.{column}:{conversation}:{direction}:{digest}"

    def _insert_ledger(self, key: bytes, entries: Iterable[LedgerEntry], now: str) -> list[LedgerEntry]:
        """Под замком и в транзакции вызывающего. INSERT OR IGNORE: блок, записанный параллельным запросом, остаётся
        первым — его вид уже ушёл провайдеру."""
        if rust is not None:
            return rust.store_ledger(self.conn, key, entries, now)
        ignored = []
        for e in entries:
            cursor = self.conn.execute(
                "INSERT OR IGNORE INTO agent_ledger(conversation, direction, digest, local_enc, wire_enc, withheld, counts, "
                "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    e.conversation, e.direction, e.digest,
                    self._enc(key, e.local, self._ledger_aad("local", e.conversation, e.direction, e.digest)),
                    self._enc(key, e.wire, self._ledger_aad("wire", e.conversation, e.direction, e.digest)),
                    e.withheld, json.dumps(e.counts), now, now,
                ),
            )

            if cursor.rowcount == 0:
                ignored.append(e)
        return ignored

    def add_ledger(self, chat_id: str, entries: Iterable[LedgerEntry]) -> list[LedgerEntry]:
        """Сохранить доставленные блоки или пары ответа без повторной записи состояния."""
        with self.lock, transaction(self.conn):
            key = self._dek(chat_id)
            return self._insert_ledger(key, entries, self._now())

    def _ledger_entry(self, row: sqlite3.Row, key: bytes) -> LedgerEntry:
        conversation, direction, digest = row["conversation"], row["direction"], row["digest"]
        return LedgerEntry(
            conversation, direction, digest,
            self._dec(key, row["local_enc"], self._ledger_aad("local", conversation, direction, digest)),
            self._dec(key, row["wire_enc"], self._ledger_aad("wire", conversation, direction, digest)),
            row["withheld"], json.loads(row["counts"]),
        )

    def _ledger_rows(self, columns: str, conversation: str, direction: str, digests: list[str]) -> Iterator[sqlite3.Row]:
        if self.conversation(conversation) is None:
            return
        unique = list(dict.fromkeys(digests))
        for start in range(0, len(unique), _IN_CHUNK):
            chunk = unique[start:start + _IN_CHUNK]
            yield from self._all(
                f"SELECT {columns} FROM agent_ledger WHERE conversation = ? AND direction = ? "
                f"AND digest IN ({', '.join('?' * len(chunk))})",
                conversation, direction, *chunk,
            )

    def ledger_get(self, chat_id: str, conversation: str, direction: str, digests: list[str]) -> dict[str, LedgerEntry]:
        """Записанные блоки разговора по отпечаткам; расшифровываются только найденные."""
        with self.lock:
            key = self._dek(chat_id)
            if rust is not None:
                return rust.storage.ledger_get(self, key, conversation, direction, digests, _IN_CHUNK, False)
            return {row["digest"]: self._ledger_entry(row, key) for row in self._ledger_rows("*", conversation, direction, digests)}

    def ledger_wire(self, chat_id: str, conversation: str, direction: str, digests: list[str]) -> dict[str, str]:
        """Для повтора у провайдера читается только уже отправленная копия блока."""
        if not digests:
            return {}
        with self.lock:
            key = self._dek(chat_id)
            if rust is not None:
                return rust.storage.ledger_get(self, key, conversation, direction, digests, _IN_CHUNK, True)
            return {
                row["digest"]: self._dec(key, row["wire_enc"], self._ledger_aad("wire", conversation, direction, row["digest"]))
                for row in self._ledger_rows("digest, wire_enc", conversation, direction, digests)
            }

    def touch_ledger(self, chat_id: str, conversation: str, direction: str, digests: list[str]) -> None:
        """Повторённые блоки — время последнего повтора (для просмотра)."""
        if not digests:
            return
        now = self._now()
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.touch_ledger(self.conn, conversation, direction, digests, _IN_CHUNK, now)
            unique = list(dict.fromkeys(digests))
            for start in range(0, len(unique), _IN_CHUNK):
                chunk = unique[start:start + _IN_CHUNK]
                self.conn.execute(
                    "UPDATE agent_ledger SET last_seen = ? WHERE conversation = ? AND direction = ? AND last_seen != ? "
                    f"AND digest IN ({', '.join('?' * len(chunk))})",
                    (now, conversation, direction, now, *chunk),
                )

    def ledger_page(self, chat_id: str, offset: int, limit: int) -> list[tuple[LedgerEntry, str]]:
        """Записи журнала чата шлюза — новые первыми — и время первой записи каждой; limit -1 — все."""
        with self.lock:
            key = self._dek(chat_id)
            rows = self._all(
                "SELECT l.* FROM agent_ledger l JOIN agent_conversations c ON c.id = l.conversation WHERE c.chat_id = ? AND c.last_seen > ? "
                "ORDER BY l.first_seen DESC, l.rowid DESC LIMIT ? OFFSET ?",
                chat_id, self._ledger_cutoff(), limit, offset,
            )
        if rust is not None:
            return rust.storage.ledger_page(key, rows)
        return [(self._ledger_entry(row, key), row["first_seen"]) for row in rows]

    def add_agent_receipt(self, chat_id: str, conversation: str, receipt: dict, receipt_id: str | None = None) -> str:
        """Квитанция перечисляет отпечатки всех блоков запроса, и повторённых, — объём разговора растёт как квадрат числа
        ходов; JSON сжимается zlib перед шифрованием (спецификация 2026-10-28, 10.4). receipt_id — id запроса, выданный
        клиенту до отправки (ключ client, X-Cleaner-Request); без него — новый."""
        request_id = receipt_id or uuid.uuid4().hex
        if rust is not None:
            data = rust.storage.receipt_data(receipt)
            with self.lock:
                rust.storage.store_receipt(self.conn, self._dek(chat_id), request_id, conversation, self._now(), data)
            return request_id
        data = zlib.compress(json.dumps(receipt, ensure_ascii=False).encode("utf-8"))
        with self.lock:
            self._run(
                "INSERT INTO agent_receipts(id, conversation, created_at, content_enc) VALUES (?, ?, ?, ?)",
                request_id, conversation, self._now(),
                crypto.seal(self._dek(chat_id), data, f"agent_receipts.content:{request_id}"),
            )
        return request_id

    @staticmethod
    def _agent_receipt(key: bytes, row: sqlite3.Row) -> dict:
        if rust is not None:
            return rust.storage.receipt(key, row)
        data = crypto.unseal(key, row["content_enc"], f"agent_receipts.content:{row['id']}")
        # До 12.11.2026 квитанция — JSON без сжатия: он начинается с «{», поток zlib — с байта 0x78.
        text = data if data.startswith(b"{") else zlib.decompress(data)
        return dict(json.loads(text), id=row["id"], conversation=row["conversation"], time=row["created_at"])

    def agent_receipts(self, chat_id: str, offset: int = 0, limit: int = 20) -> list[dict]:
        with self.lock:
            key = self._dek(chat_id)
            rows = self._all(
                "SELECT r.* FROM agent_receipts r JOIN agent_conversations c ON c.id = r.conversation WHERE c.chat_id = ? AND c.last_seen > ? "
                "ORDER BY r.created_at DESC, r.rowid DESC LIMIT ? OFFSET ?", chat_id, self._ledger_cutoff(), limit, offset,
            )
        if rust is not None:
            return rust.storage.receipts(key, rows)
        return [self._agent_receipt(key, row) for row in rows]

    def agent_receipt(self, chat_id: str, request_id: str) -> dict | None:
        with self.lock:
            row = self._one(
                "SELECT r.* FROM agent_receipts r JOIN agent_conversations c ON c.id = r.conversation "
                "WHERE c.chat_id = ? AND r.id = ? AND c.last_seen > ?", chat_id, request_id, self._ledger_cutoff(),
            )
            return None if row is None else self._agent_receipt(self._dek(chat_id), row)

    def prune_agent(self, before: str) -> int:
        """Удаляет просроченные разговоры и осиротевшие чаты, включая просроченные текущие чаты ключей."""
        with self.lock, transaction(self.conn):
            if rust is not None:
                expired, orphans = rust.storage.prune_agent(self.conn, before)
            else:
                expired = self.conn.execute("DELETE FROM agent_conversations WHERE last_seen <= ?", (before,)).rowcount
                orphans = [row["id"] for row in self.conn.execute(
                    "SELECT id FROM chats WHERE kind = 'agent' "
                    "AND NOT EXISTS (SELECT 1 FROM agent_conversations c WHERE c.chat_id = chats.id) "
                    "AND (created_at <= ? OR NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.chat_id = chats.id))", (before,),
                ).fetchall()]
                self.conn.executemany("DELETE FROM chats WHERE id = ?", ((chat_id,) for chat_id in orphans))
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

    # --- настройки в базе ---------------------------------------------------------

    def setting(self, key: str) -> str | None:
        row = self._one("SELECT value FROM settings WHERE key = ?", key)
        return None if row is None else row["value"]

    def set_setting(self, key: str, value: str) -> None:
        self._run(
            "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            key, value,
        )

    # --- эталонный набор (FR-6.10, QA-1) -----------------------------------------------

    @staticmethod
    def _gold_source(meta: dict) -> str | None:
        return meta.get("source") or (f"chat:{meta['chat']}" if meta.get("chat") else None)

    def _gold_text(self, gold_id: str) -> str:
        row = self._one("SELECT text_enc FROM gold WHERE id = ?", gold_id)
        return self._dec(self.global_key, row["text_enc"], f"gold.text:{gold_id}")

    def add_gold(self, user_id: str | None, text: str, spans: list[dict], metadata: dict | None = None,
                 *, source_item: tuple[str, str, int] | None = None, shown: str | None = None) -> str:
        key = self.global_key
        metadata = metadata or {}
        with self.lock, transaction(self.conn):
            if rust is not None:
                return rust.storage.save_gold(self, user_id, text, spans, metadata, source_item, shown)
            if source_item is not None:
                chat_id, item_id, version = source_item
                item = self.conn.execute(
                    "SELECT c.version FROM items i JOIN chats c ON c.id = i.chat_id "
                    "WHERE i.id = ? AND i.chat_id = ? AND i.kind = 'input' AND i.status = 'done'", (item_id, chat_id),
                ).fetchone()
                if item is None:
                    raise KeyError(item_id)
                if item["version"] != version or (
                    shown is not None and shown != self.gold_item_revision(chat_id, item_id, text)
                ):
                    raise StaleState(chat_id)
                if any(not 0 <= span["start"] < span["end"] <= len(text) for span in spans):
                    raise ValueError("Разметка выходит за границы текста")
                metadata = metadata | {"chat": chat_id, "item": item_id}
            requested = metadata.get("purpose") or ""
            by_item = legacy = None
            partitions = []
            if source_item is not None or requested:
                for row in self.conn.execute("SELECT id, metadata_enc FROM gold WHERE metadata_enc IS NOT NULL"):
                    previous = json.loads(self._dec(key, row["metadata_enc"], f"gold.metadata:{row['id']}"))
                    purpose = previous.get("purpose") or ""
                    if purpose and purpose != requested:
                        partitions.append((row["id"], purpose, self._gold_source(previous)))
                    if source_item is None:
                        continue
                    if previous.get("chat") == chat_id and previous.get("item") == item_id:
                        if purpose and requested and purpose != requested:
                            raise ValueError("Этот текст уже сохранён для другого назначения эталона")
                        if by_item is None or purpose:
                            by_item = row["id"], previous
                    elif (not previous.get("item") and self._belongs(previous, chat_id)
                          and text == self._gold_text(row["id"])):
                        if legacy is None or purpose:
                            legacy = row["id"], previous

            # При повторном сохранении сначала восстанавливаем назначение и источник, затем проверяем пересечения.
            match = by_item or legacy
            gold_id, matched = match or (uuid.uuid4().hex, {})
            purpose = requested or matched.get("purpose")
            if purpose:
                if source_item is not None:
                    metadata["purpose"] = purpose
                    metadata["source"] = metadata.get("source") or matched.get("source") or f"chat:{chat_id}"
                source = self._gold_source(metadata)
                for other_id, other_purpose, other_source in partitions:
                    if purpose == other_purpose:
                        continue
                    if (source is not None and source == other_source) or text == self._gold_text(other_id):
                        raise ValueError("Примеры одного источника нельзя разделять между настройкой и контролем")
            spans_json, metadata_json = json.dumps(spans), json.dumps(metadata)
            self._gold_overview = None
            if match:
                existing = self._one("SELECT text_enc, spans_enc, metadata_enc FROM gold WHERE id = ?", gold_id)
                if (text, spans_json, metadata_json) != (
                    self._dec(key, existing["text_enc"], f"gold.text:{gold_id}"),
                    self._dec(key, existing["spans_enc"], f"gold.spans:{gold_id}"),
                    self._dec(key, existing["metadata_enc"], f"gold.metadata:{gold_id}"),
                ):
                    self.conn.execute("UPDATE gold SET text_enc = ?, spans_enc = ?, metadata_enc = ? WHERE id = ?", (
                        self._enc(key, text, f"gold.text:{gold_id}"),
                        self._enc(key, spans_json, f"gold.spans:{gold_id}"),
                        self._enc(key, metadata_json, f"gold.metadata:{gold_id}"), gold_id,
                    ))
            else:
                self.conn.execute(
                    "INSERT INTO gold(id, user_id, text_enc, spans_enc, created_at, metadata_enc) VALUES (?, ?, ?, ?, ?, ?)",
                    (gold_id, user_id, self._enc(key, text, f"gold.text:{gold_id}"),
                     self._enc(key, spans_json, f"gold.spans:{gold_id}"), self._now(),
                     self._enc(key, metadata_json, f"gold.metadata:{gold_id}")),
                )
        return gold_id

    def gold_annotation(self, gold_id: str) -> tuple[str, list] | None:
        row = self._one("SELECT text_enc, spans_enc FROM gold WHERE id = ?", gold_id)
        if row:
            if rust is not None:
                return rust.storage.gold_annotation(self.global_key, gold_id, row)
            return (self._dec(self.global_key, row["text_enc"], f"gold.text:{gold_id}"),
                    json.loads(self._dec(self.global_key, row["spans_enc"], f"gold.spans:{gold_id}")))
        return None

    def gold(self) -> list[GoldRow]:
        key = self.global_key
        rows = self._all("SELECT * FROM gold ORDER BY created_at, id")
        if rust is not None:
            return rust.storage.gold_rows(key, rows, False)
        return [
            GoldRow(
                row["id"], row["user_id"],
                self._dec(key, row["text_enc"], f"gold.text:{row['id']}"),
                json.loads(self._dec(key, row["spans_enc"], f"gold.spans:{row['id']}")),
                row["created_at"],
                json.loads(self._dec(key, row["metadata_enc"], f"gold.metadata:{row['id']}")) if row["metadata_enc"] else {},
            )
            for row in rows
        ]

    def gold_overview(self) -> tuple[int, dict]:
        from cleaner.eval.coverage import matrix

        with self.lock:
            if rust is not None:
                return rust.storage.gold_overview(self, matrix)
            version = self.conn.execute("PRAGMA data_version").fetchone()[0]
            if self._gold_overview is None or self._gold_overview[0] != version:
                rows = self._all("SELECT id, spans_enc, metadata_enc FROM gold")
                key = self.global_key
                examples = [
                    GoldRow(row["id"], "", "", json.loads(self._dec(key, row["spans_enc"], f"gold.spans:{row['id']}")), "",
                            json.loads(self._dec(key, row["metadata_enc"], f"gold.metadata:{row['id']}"))
                            if row["metadata_enc"] else {})
                    for row in rows
                ]
                self._gold_overview = version, len(examples), matrix(examples)
            return self._gold_overview[1:]

    def delete_gold(self, gold_id: str) -> bool:
        with self.lock:
            self._gold_overview = None
            deleted = self._run("DELETE FROM gold WHERE id = ?", gold_id) == 1
        if deleted and self.truncate_wal() == "busy":
            self.audit("error", kind=CheckpointBusy.__name__, stage="gold_delete")
        return deleted

    @staticmethod
    def _belongs(meta: dict, chat_id: str) -> bool:
        if "chat" in meta:
            return meta["chat"] == chat_id
        return meta.get("source") == f"chat:{chat_id}"

    def gold_item_revision(self, chat_id: str, item_id: str, text: str) -> str:
        """Версия сохранённых полей для формы. Перешифрование при правке меняет отпечаток."""
        with self.lock:
            links = self.gold_links(chat_id)
            if rust is not None:
                return rust.storage.gold_revision(self.conn, self.global_key, item_id, text, links)
            digest = hashlib.sha256()
            for gold_id, meta in sorted(links.items()):
                if meta.get("item") not in (item_id, None):
                    continue
                row = self._one("SELECT text_enc, spans_enc, metadata_enc FROM gold WHERE id = ?", gold_id)
                if row is None or (not meta.get("item") and text != self._dec(
                    self.global_key, row["text_enc"], f"gold.text:{gold_id}",
                )):
                    continue
                digest.update(gold_id.encode())
                for field in ("text_enc", "spans_enc", "metadata_enc"):
                    digest.update(hashlib.sha256(row[field]).digest())
        return digest.hexdigest()

    @staticmethod
    def gold_links_digest(examples: dict[str, dict]) -> str:
        if rust is not None:
            return rust.storage.links_digest(examples)
        composition = sorted((key, meta.get("purpose") or "") for key, meta in examples.items())
        return hashlib.sha256(json.dumps(composition).encode()).hexdigest()

    def chat_gold(self, chat_id: str) -> list[str]:
        return list(self.gold_links(chat_id))

    def gold_links(self, chat_id: str) -> dict[str, dict]:
        """Примеры эталона, сохранённые из чата: отметка chat в метаданных (ChatService.save_gold) или источник по
        умолчанию «chat:<id>» у сохранённых до отметки. Расшифровываются только метаданные, не тексты."""
        key = self.global_key
        rows = self._all("SELECT id, metadata_enc FROM gold WHERE metadata_enc IS NOT NULL")
        if rust is not None:
            return rust.storage.gold_links(key, chat_id, rows)
        found = {}
        for row in rows:
            metadata = json.loads(self._dec(key, row["metadata_enc"], f"gold.metadata:{row['id']}"))
            if self._belongs(metadata, chat_id):
                found[row["id"]] = metadata
        return found

    # --- словарь, шаблоны, политики -------------------------------------------

    def dictionary_timestamps(self) -> Iterator[str]:
        """Следующие отметки в порядке вставки внутри одной транзакции импорта."""
        last = self.conn.execute("SELECT max(created_at) FROM dictionary").fetchone()[0]
        stamp = self.clock.now()
        if last:
            stamp = max(stamp, datetime.fromisoformat(last) + timedelta(microseconds=1))
        while True:
            yield stamp.isoformat(timespec="microseconds")
            stamp += timedelta(microseconds=1)

    def _insert_dictionary(
        self, list_: str, value: str, type_: EntityType | None, aliases: tuple[str, ...], comment: str,
        inflect: bool = False, *, entry_id: str = "", created_at: str = "",
    ) -> str:
        entry_id = entry_id or uuid.uuid4().hex
        if not created_at:
            created_at = next(self.dictionary_timestamps())
        key = self.global_key
        if rust is not None:
            rust.storage.insert_dictionary(self.conn, key, (entry_id, list_, type_.value if type_ else None),
                                           value, aliases, comment, (created_at, inflect))
            return entry_id
        self.conn.execute(
            "INSERT INTO dictionary(id, list, type, value_enc, aliases_enc, comment_enc, created_at, inflect)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entry_id, list_, type_.value if type_ else None,
                self._enc(key, value, f"dictionary.value:{entry_id}"),
                self._enc(key, json.dumps(list(aliases), ensure_ascii=False), f"dictionary.aliases:{entry_id}"),
                self._enc(key, comment, f"dictionary.comment:{entry_id}"),
                created_at, int(inflect),
            ),
        )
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
            if rust is not None:
                return rust.storage.import_dictionary(self, list_, values, type_.value if type_ else None,
                                                      inflect, aliases or {})
            known = {row.value.lower() for row in self.dictionary() if row.list == list_}
            stamps = self.dictionary_timestamps()
            count = 0
            for value in values:
                norm = value.lower()
                if norm in known:
                    continue
                self._insert_dictionary(list_, value, type_, tuple((aliases or {}).get(value, ())), "", inflect,
                                        created_at=next(stamps))
                known.add(norm)
                count += 1
        return count

    def update_dictionary(self, entry_id: str, aliases: tuple[str, ...], comment: str, inflect: bool) -> None:
        """Правка записи: варианты, комментарий и отметка падежей; значение, список и тип не меняются."""
        key = self.global_key
        if rust is not None:
            with self.lock:
                rust.storage.update_dictionary(self.conn, key, entry_id, aliases, comment, inflect)
        else:
            self._run(
                "UPDATE dictionary SET aliases_enc = ?, comment_enc = ?, inflect = ? WHERE id = ?",
                self._enc(key, json.dumps(list(aliases), ensure_ascii=False), f"dictionary.aliases:{entry_id}"),
                self._enc(key, comment, f"dictionary.comment:{entry_id}"), int(inflect), entry_id,
            )
        dictionary.inflected.cache_clear()

    def dictionary(self) -> list[DictionaryRow]:
        key = self.global_key
        rows = self._all("SELECT * FROM dictionary ORDER BY created_at, id")
        if rust is not None:
            return rust.storage.dictionary(key, rows)
        return [
            DictionaryRow(
                row["id"], row["list"], EntityType(row["type"]) if row["type"] else None,
                self._dec(key, row["value_enc"], f"dictionary.value:{row['id']}"),
                tuple(json.loads(self._dec(key, row["aliases_enc"], f"dictionary.aliases:{row['id']}"))),
                self._dec(key, row["comment_enc"], f"dictionary.comment:{row['id']}"), bool(row["inflect"]), row["created_at"],
            )
            for row in rows
        ]

    def in_dictionary(self, list_: str, value: str) -> bool:
        """Значение уже есть в списке — без учёта регистра, как при импорте CSV. Значения зашифрованы,
        поэтому сравнение — после расшифровки только значений нужного списка, до первого совпадения."""
        if rust is not None:
            return rust.storage.in_dictionary(self, list_, value)
        wanted = value.lower()
        return any(
            self._dec(self.global_key, row["value_enc"], f"dictionary.value:{row['id']}").lower() == wanted
            for row in self._all("SELECT id, value_enc FROM dictionary WHERE list = ? ORDER BY created_at, id", list_)
        )

    def delete_dictionary(self, entry_id: str) -> None:
        self._run("DELETE FROM dictionary WHERE id = ?", entry_id)
        dictionary.inflected.cache_clear()

    def add_pattern(self, name: str, regex: str, type_: EntityType) -> str:
        pattern_id = uuid.uuid4().hex
        if rust is not None:
            with self.lock:
                rust.storage.add_pattern(self.conn, self.global_key, pattern_id, name, regex, type_.value)
            return pattern_id
        self._run(
            "INSERT INTO patterns(id, name_enc, regex_enc, type, enabled) VALUES (?, ?, ?, ?, 1)", pattern_id,
            self._enc(self.global_key, name, f"patterns.name:{pattern_id}"),
            self._enc(self.global_key, regex, f"patterns.regex:{pattern_id}"), type_.value,
        )
        return pattern_id

    def patterns(self) -> list[PatternRow]:
        records = self._all("SELECT * FROM patterns ORDER BY rowid")
        if rust is not None:
            return rust.storage.patterns(self.global_key, records)
        rows = [
            PatternRow(
                row["id"], self._dec(self.global_key, row["name_enc"], f"patterns.name:{row['id']}"),
                self._dec(self.global_key, row["regex_enc"], f"patterns.regex:{row['id']}"),
                EntityType(row["type"]), bool(row["enabled"]),
            )
            for row in records
        ]
        return sorted(rows, key=lambda pattern: pattern.name)

    def delete_pattern(self, pattern_id: str) -> bool:
        deleted = self._run("DELETE FROM patterns WHERE id = ?", pattern_id) == 1
        if deleted and self.truncate_wal() == "busy":
            self.audit("error", kind=CheckpointBusy.__name__, stage="pattern_delete")
        return deleted

    def policies(self) -> dict[EntityType, Policy]:
        rows = self._all("SELECT type, policy FROM policies")
        if rust is not None:
            return rust.storage.policies(rows)
        result = default_policies()
        for row in rows:
            result[EntityType(row["type"])] = Policy(row["policy"])
        return result

    def set_policy(self, type_: EntityType, policy: Policy) -> None:
        self._run("INSERT OR REPLACE INTO policies(type, policy) VALUES (?, ?)", type_.value, policy.value)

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
        if rust is not None:
            return rust.storage.settings(self, rows, suffixes)
        always = tuple(
            dictionary.entry(r.type, r.value, r.aliases, r.inflect) for r in rows if r.list == "always" and r.type is not None
        )
        never = frozenset(v.strip().lower() for r in rows if r.list == "never" for v in (r.value, *r.aliases) if v.strip())
        patterns = tuple(CustomPattern(p.name, p.regex, p.type) for p in self.patterns() if p.enabled)
        return Settings(always=always, never=never, patterns=patterns, policies=self.policies(), internal_suffixes=suffixes)

    # --- журнал и копия --------------------------------------------------------

    def audit(self, event: str, user_id: str | None = None, chat_id: str | None = None, **details: object) -> None:
        """Только идентификаторы и счётчики: оригиналы и тексты сюда не передаются (FR-11.2)."""
        now = self.clock.now()
        with self.lock:
            self._audit_row(now, event, user_id, chat_id, **details)
            if not self.conn.in_transaction and self._audit_purged != now.date().isoformat():
                self._purge_audit(now)

    def _audit_row(self, now, event, user_id=None, chat_id=None, **details):
        if rust is not None:
            return rust.storage.audit_row(self.conn, now.isoformat(timespec="seconds"), event, user_id, chat_id, details)
        self._run(
            "INSERT INTO audit(ts, user_id, chat_id, event, details) VALUES (?, ?, ?, ?, ?)",
            now.isoformat(timespec="seconds"), user_id, chat_id, event, json.dumps(details, ensure_ascii=False),
        )

    def _purge_audit(self, now: datetime) -> None:
        """Раз в сутки — с первым событием после запуска и после смены дня — удаляет события старше AUDIT_DAYS одним
        DELETE по индексу audit_by_ts, под замком вызывающего. Число удалённых записывается той же транзакцией."""
        with transaction(self.conn):
            before = (now - timedelta(days=AUDIT_DAYS)).isoformat(timespec="seconds")
            if rust is not None:
                rust.storage.purge_audit(self.conn, now.isoformat(timespec="seconds"), before, AUDIT_DAYS)
            else:
                removed = self._run("DELETE FROM audit WHERE ts < ?", before)
                if removed:
                    self._audit_row(now, "audit_purged", count=removed, days=AUDIT_DAYS)
        self._audit_purged = now.date().isoformat()

    @staticmethod
    def _audit_where(
        event: str | None, user_id: str | None, since: str | None, before: str | None, kind: str | None,
    ) -> tuple[str, list]:
        """Условие отбора журнала; событие и время идут по индексам audit_by_event и audit_by_ts."""
        if rust is not None:
            return rust.storage.audit_where(event, user_id, since, before, kind)
        sql, args = " WHERE 1 = 1", []
        for condition, value in (
            ("event = ?", event), ("user_id = ?", user_id), ("ts >= ?", since), ("ts < ?", before),
            ("json_extract(details, '$.kind') = ?", kind),
        ):
            if value:
                sql += f" AND {condition}"
                args.append(value)
        return sql, args

    def audit_count(
        self, event: str | None = None, user_id: str | None = None,
        since: str | None = None, before: str | None = None, kind: str | None = None,
    ) -> int:
        """Число событий отбора audit_events — без загрузки строк и разбора JSON."""
        where, args = self._audit_where(event, user_id, since, before, kind)
        return self._one("SELECT COUNT(*) FROM audit" + where, *args)[0]

    def audit_sums(
        self, event: str, fields: tuple[str, ...], counters: tuple[str, ...], since: str | None = None,
        before: str | None = None,
    ) -> list[dict]:
        """Суммы счётчиков событий отбора по значениям полей подробностей — агрегатом SQLite по индексу, без загрузки
        и разбора каждой строки (отчёт «Сохранность меток» за 30 дней — это все ответы шлюза). Строка: поля (None, если
        поля нет), events — число событий, счётчики — суммы. Имена полей и счётчиков — из кода, не из запроса."""
        if rust is not None:
            with self.lock:
                return rust.storage.audit_sums(self.conn, event, fields, counters, since, before)
        where, args = self._audit_where(event, None, since, before, None)
        columns = [f"json_extract(details, '$.{name}') AS {name}" for name in fields]
        sums = [f"SUM(COALESCE(json_extract(details, '$.{name}'), 0)) AS {name}" for name in counters]
        sql = (f"SELECT {', '.join(columns)}, COUNT(*) AS events, {', '.join(sums)} FROM audit{where} "
               f"GROUP BY {', '.join(map(str, range(1, len(fields) + 1)))}")
        return [dict(row) for row in self._all(sql, *args)]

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
        if rust is not None:
            return rust.storage.audit_events(self, (event, user_id, since, before, kind), limit, offset)
        where, args = self._audit_where(event, user_id, since, before, kind)
        sql = "SELECT id, ts, user_id, chat_id, event, details FROM audit" + where + " ORDER BY ts DESC, id DESC"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            args += [limit, offset]
        rows = self._all(sql, *args)
        return [
            AuditRow(row["id"], row["ts"], row["user_id"], row["chat_id"], row["event"], json.loads(row["details"]))
            for row in rows
        ]

    @contextmanager
    def audit_export(self, event, user_id, since, before) -> Iterator[tuple[int, Iterator[list[AuditRow]]]]:
        """Freeze the selected audit rows, then read the snapshot in batches outside the repository lock."""
        with closing(sqlite3.connect("", check_same_thread=False)) as snapshot:
            with self.lock:
                now = self.clock.now()
                if self._audit_purged != now.date().isoformat():
                    self._purge_audit(now)
                if rust is not None:
                    rust.storage.audit_snapshot(self.conn, snapshot, (event, user_id, since, before, None))
                else:
                    where, args = self._audit_where(event, user_id, since, before, None)
                    snapshot.execute("CREATE TABLE events (id, ts, user_id, chat_id, event, details)")
                    snapshot.executemany("INSERT INTO events VALUES (?,?,?,?,?,?)", self.conn.execute(
                        "SELECT id, ts, user_id, chat_id, event, details FROM audit" + where + " ORDER BY ts DESC, id DESC", args))

            def batches():
                with closing(snapshot.execute("SELECT * FROM events ORDER BY rowid")) as rows:
                    while chunk := rows.fetchmany(256):
                        if rust is not None:
                            yield rust.storage.audit_rows(chunk)
                        else:
                            yield [AuditRow(*row[:5], json.loads(row[5])) for row in chunk]

            with closing(batches()) as pages:
                yield snapshot.total_changes, pages

    def backup(self, target: Path) -> None:
        """Копия базы средствами SQLite, без остановки службы. Ключ в копию не входит."""
        path = self._one("PRAGMA database_list")["file"]
        if not path:
            with self.lock:
                db.backup(self.conn, target)
            return
        with self.reading(), closing(db.connect(path, read_only=True)) as source:
            db.backup(source, target)
