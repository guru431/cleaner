"""Пароли, токены сессий, ограничение попыток входа (раздел 13 спецификации)."""
from __future__ import annotations

import asyncio
import hashlib
import secrets
import threading
import unicodedata
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from starlette.responses import Response

from cleaner.clock import Clock
from cleaner.native import rust
from cleaner.storage.repo import API_KEY_PREFIX

MIN_PASSWORD = 12
API_KEY_NAME = 100


def set_workspace_cookie(response: Response, key: str, value: str, *, max_age: int | None = None) -> None:
    """Emit Partitioned on Python 3.12 as well as newer interpreters."""
    response.set_cookie(key, value, max_age=max_age, expires=0 if max_age == 0 else None,
                        path="/", secure=True, httponly=True, samesite="none")
    name, cookie = response.raw_headers[-1]
    response.raw_headers[-1] = (name, cookie + b"; Partitioned")


def local_login(value: str) -> str:
    if rust is not None:
        return rust.account_name(value, 100, True)
    login = value.strip()
    if not login:
        raise ValueError("Укажите логин и роль")
    if len(login) > 100 or any(unicodedata.category(char) == "Cc" for char in value):
        raise ValueError("Логин — не более 100 знаков без управляющих символов")
    return login


def api_key_name(value: str) -> str:
    if rust is not None:
        try:
            return rust.account_name(value, API_KEY_NAME, False)
        except ValueError as exc:
            if str(exc) != "length":
                raise
            raise ValueError(f"Имя ключа — от 1 до {API_KEY_NAME} знаков") from None
    """Имя ключа пригодно для формы и табличного вывода CLI."""
    if any(unicodedata.category(char) == "Cc" for char in value):
        raise ValueError("В имени ключа недопустимы управляющие знаки")
    value = value.strip()
    if not 1 <= len(value) <= API_KEY_NAME:
        raise ValueError(f"Имя ключа — от 1 до {API_KEY_NAME} знаков")
    return value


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


def _password_job(password: str) -> Future[str]:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"пароль короче {MIN_PASSWORD} знаков")
    return _hashing.submit(_hasher.hash, password)


def hash_password(password: str) -> str:
    """Хэш нового пароля. Ждёт места без срока: впереди в очереди только входы, а каждый из них
    уходит из неё не позже чем через HASH_WAIT."""
    return _password_job(password).result()


def verify_password(password_hash: str | None, password: str) -> bool:
    """Для неизвестного логина хэш всё равно считается: по времени ответа логины не различить.
    Выполняется в пуле Argon2 (check_password)."""
    if not password_hash:
        _hasher.hash(password)
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


async def new_password_hash(password: str) -> str:
    return await asyncio.wrap_future(_password_job(password))


async def check_password(password_hash: str | None, password: str) -> bool:
    """Проверка пароля при входе: место в пуле Argon2 ждётся в цикле событий, без потока."""
    job = _hashing.submit(verify_password, password_hash, password)
    result = asyncio.wrap_future(job)
    done, _ = await asyncio.wait({result}, timeout=HASH_WAIT)
    if not done and job.cancel():       # не началась — места заняты; началась в последний момент — дождаться её
        raise Busy()
    return await result


def new_token() -> str:
    return secrets.token_urlsafe(32)        # 256 бит


def new_api_key() -> str:
    """Ключ доступа программы (FR-13.1): приставка и 256 бит, 46 знаков. В базе — token_hash и последние четыре знака."""
    return API_KEY_PREFIX + secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """В базе хранится только хэш токена: копия базы не даёт войти."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def throttle_key(login: str) -> bytes:
    return hashlib.sha256(login.lower().encode("utf-8", "surrogatepass")).digest()


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)


class Throttle:
    """После пяти неудач подряд вход по логину откладывается: 1, 2, 4… секунды, не больше 5 минут.

    Неудачи и успехи входа записываются из пула потоков, поэтому записи меняются под замком.
    Пароль входа идёт в счёт до проверки (attempt): пауза, прочитанная до Argon2, и неудача, записанная после,
    пропускали к проверке все одновременные попытки разом.
    """

    FREE = 5
    LIMIT = 300.0
    _KEEP = 10_000          # перебор случайных логинов не раздувает память

    def __init__(self, clock: Clock):
        self.clock = clock
        self._failures: dict[bytes, tuple[int, datetime]] = {}
        self._native = rust.Attempts(self.FREE, self.LIMIT, self._KEEP) if rust is not None else None
        self.lock = threading.Lock()

    @property
    def failures(self) -> dict[bytes, tuple[int, datetime]]:
        if self._native is None:
            return self._failures
        return {key: (count, _EPOCH + micros * _MICROSECOND)
                for key, (count, micros) in self._native.snapshot().items()}

    def _micros(self) -> int:
        return (self.clock.now() - _EPOCH) // _MICROSECOND

    def _limits(self):
        return self.FREE, self.LIMIT, self._KEEP

    def _wait(self, key: bytes) -> float:
        count, last = self.failures.get(key, (0, None))
        if count < self.FREE or last is None:
            return 0.0
        delay = min(2.0 ** min(count - self.FREE, 9), self.LIMIT)
        return max(0.0, delay - (self.clock.now() - last).total_seconds())

    def wait(self, login: str) -> float:
        with self.lock:
            if self._native is not None:
                return self._native.check(throttle_key(login), self._micros(), False, self._limits())
            return self._wait(throttle_key(login))

    def failed(self, login: str) -> None:
        with self.lock:
            if self._native is not None:
                self._native.failed(throttle_key(login), self._micros(), self._limits())
                return
            self._fail(throttle_key(login))

    def _fail(self, key: bytes) -> None:
        count, _ = self.failures.pop(key, (0, None))
        if len(self.failures) >= self._KEEP:
            self._forget()
        self.failures[key] = (count + 1, self.clock.now())

    def attempt(self, login: str) -> float:
        """Пауза логина; без паузы попытка сразу записывается неудачей — до проверки пароля. Верный пароль
        снимает счёт (succeeded), непроверенный возвращает попытку (cancel). Одновременных проверок
        одного логина поэтому не больше, чем последовательных: пять до первой паузы, затем по одной на паузу."""
        with self.lock:
            if self._native is not None:
                return self._native.check(throttle_key(login), self._micros(), True, self._limits())
            wait = self._wait(throttle_key(login))
            if not wait:
                self._fail(throttle_key(login))
            return wait

    def cancel(self, login: str) -> None:
        """Попытка не состоялась (пароль не проверялся): одна неудача из счёта снимается."""
        with self.lock:
            if self._native is not None:
                self._native.reset(throttle_key(login), False)
                return
            count, last = self.failures.get(throttle_key(login), (0, None))
            if count > 1:
                self.failures[throttle_key(login)] = (count - 1, last)
            else:
                self.failures.pop(throttle_key(login), None)

    def _forget(self) -> None:
        """Место под новый логин. Забываются записи без действующей паузы и меньше чем с пятью неудачами:
        иначе перебор случайных логинов вытеснил бы запись атакуемой учётной записи и обнулил её счёт —
        и когда её пауза уже истекла. Нет таких — уходит одна запись без паузы, нет и их — самая давняя.
        Есть ли логин в базе, не учитывается: иначе по ответам 401 и 429 после перебора было бы видно,
        какие логины существуют."""
        idle = [key for key in self.failures if not self._wait(key)]      # от давней неудачи к свежей
        light = [key for key in idle if self.failures[key][0] < self.FREE]
        for key in light or idle[:1] or [next(iter(self.failures))]:
            del self.failures[key]

    def succeeded(self, login: str) -> None:
        with self.lock:
            if self._native is not None:
                self._native.reset(throttle_key(login), True)
                return
            self.failures.pop(throttle_key(login), None)
