"""Пароли, токены сессий, ограничение попыток входа (раздел 13 спецификации)."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher

from cleaner.clock import Clock
from cleaner.native import rust
from cleaner.storage.repo import API_KEY_PREFIX

MIN_PASSWORD = 12
API_KEY_NAME = 100


def local_login(value: str) -> str:
    return rust.account_name(value, 100, True)


def api_key_name(value: str) -> str:
    return rust.api_key_name(value, API_KEY_NAME)


_hasher = PasswordHasher()          # Argon2id с параметрами библиотеки по умолчанию
# Хэш берёт 64 МиБ: анонимных входов разом может быть сколько угодно. Argon2 считается только в своём пуле
# из HASH_SLOTS потоков, и очередь к нему — задания пула, а не потоки: вход ждёт места в цикле событий
# и не держит потоков общего пула Starlette (их сорок, ими же обслуживаются все страницы). Вход, не
# получивший места за HASH_WAIT секунд, снимает своё задание; хэш нового пароля ждёт в той же очереди.
HASH_SLOTS = 4
HASH_WAIT = 5.0
_hashing = ThreadPoolExecutor(HASH_SLOTS, thread_name_prefix="cleaner-argon2")


class Busy(Exception):
    """Места для проверки пароля заняты дольше HASH_WAIT: пароль не проверялся."""


verify_password = rust.verify_password


def hash_password(password: str) -> str:
    """Хэш нового пароля. Ждёт места без срока: впереди в очереди только входы, а каждый из них
    уходит из неё не позже чем через HASH_WAIT."""
    return rust.password_job(password).result()


async def new_password_hash(password: str) -> str:
    return await asyncio.wrap_future(rust.password_job(password))


async def check_password(password_hash: str | None, password: str) -> bool:
    """Проверка пароля при входе: место в пуле Argon2 ждётся в цикле событий, без потока."""
    job = _hashing.submit(verify_password, password_hash, password)
    result = asyncio.wrap_future(job)
    done, _ = await asyncio.wait({result}, timeout=HASH_WAIT)
    if not done and job.cancel():       # не началась — места заняты; началась в последний момент — дождаться её
        raise Busy()
    return await result


new_token = rust.new_token


def new_api_key() -> str:
    """Ключ доступа программы (FR-13.1): приставка и 256 бит, 46 знаков. В базе — token_hash и последние четыре знака."""
    return rust.new_api_key(API_KEY_PREFIX)


token_hash = rust.token_hash
throttle_key = rust.throttle_key


class Throttle(rust.Attempts):
    """После пяти неудач подряд вход по логину откладывается: 1, 2, 4… секунды, не больше 5 минут.

    Проверка паузы и запись попытки выполняются за одну операцию в Rust.
    Пароль входа идёт в счёт до проверки (attempt): пауза, прочитанная до Argon2, и неудача, записанная после,
    пропускали к проверке все одновременные попытки разом.
    """

    FREE = 5
    LIMIT = 300.0
    _KEEP = 10_000          # перебор случайных логинов не раздувает память

    _EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
    _MICROSECOND = timedelta(microseconds=1)

    def __new__(cls, clock: Clock):
        return super().__new__(cls, cls.FREE, cls.LIMIT, cls._KEEP)

    def __init__(self, clock: Clock):
        self.clock = clock
