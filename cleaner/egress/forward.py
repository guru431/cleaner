"""Отправка запроса шлюза агентов (спецификация 2026-10-28, разделы 5, 8.9, 9.1): AgentOutgoing из ядра → провайдер,
поток байтов ответа → обратно, без разбора.

Принимает только AgentOutgoing, собранный pipeline (SEC-1), и сам повторяет проверку утечек по новым и служебным строкам
(SEC-2). Ключ — подключения Cleaner по его способу; ключи агента сюда не доходят: заголовки отобрал pipeline. HTTPS, кроме
петли (SEC-13); переадресации и повторы не выполняются, прокси из окружения не читается. Тело запроса, ответ и ключ не
попадают ни в логи, ни в сообщения об ошибках."""
from __future__ import annotations

import socket
import sys
import threading
from collections.abc import Callable, Iterator
from http.cookiejar import CookieJar, DefaultCookiePolicy
from urllib.parse import urlsplit

import httpx

from cleaner.core.pipeline import AgentOutgoing, checked_leaks
from cleaner.core.types import ChatState, Settings
from cleaner.egress import ProviderError
from cleaner.egress.cloud import Connection, LeakDetected, _headers, check_url
from cleaner.egress.pinned import Target
from cleaner.egress.streaming import EVENT_BYTES, RESPONSE_BYTES, ResponseLimit, bounded_lines, native_body
from cleaner.native import rust

_TIMEOUT = httpx.Timeout(30.0, read=300.0)          # агент с рассуждениями молчит минутами до первого слова
_PASSED = ("content-type", "request-id", "retry-after")      # заголовки провайдера агенту, если протокол не задал свои
_LIMITS = httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=60.0)
EVENT_LINES = 32_768

# Соединения с провайдером переиспользуются (замер 30.10.2026: установка TLS — 0,19–0,43 с на ход агента). Клиент — на
# источник scheme://host:port, общий для потоков пула шлюза. Вход агента по подписке — заголовок запроса, не клиента.
_pinned = rust.AgentPool()
_clients: dict[str, httpx.Client] = _pinned.shared
_clients_lock = threading.Lock()
# Клиенты проверенных адресов ключа client — отдельно и с пределом: адрес выбирает пользователь Studio, и каждое новое
# имя или IP (wildcard DNS, сеть доставки) иначе добавляло бы клиент со своим SSL-контекстом навсегда.
PINNED_CLIENTS = 64


def _new_client(scheme: str) -> httpx.Client:
    # Cookie провайдера (__cf_bm и другие) не хранятся: общий клиент отдал бы их запросам других агентов и входов.
    return httpx.Client(
        trust_env=False, follow_redirects=False, timeout=_TIMEOUT, limits=_LIMITS,
        verify=scheme != "http",  # HTTP разрешён только на петле: TLS и загрузка CA ему не нужны.
        cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
    )


def _client(url: str) -> httpx.Client:
    parts = urlsplit(url)
    with _clients_lock:
        return _pinned.client(parts, _new_client)


def _lease(url: str, address: str) -> tuple[httpx.Client, Callable[[], None]]:
    """Клиент проверенного адреса (pinned.Target) и release — один раз по концу запроса или ответа. Пул httpx сверяет
    соединения по адресу запроса, а он тогда — IP, поэтому клиент — на имя и адрес: соединение с SNI одного имени не
    достаётся другому, смена адреса не берёт старое. Сверх PINNED_CLIENTS вытесняется давно не нужный: свободный
    закрывается сразу, занятый — своим последним release (close оборвал бы идущий поток)."""
    parts = urlsplit(url)
    with _clients_lock:
        client, release, idle = _pinned.acquire(parts, address, _new_client, _clients_lock, PINNED_CLIENTS)
    for old in idle:
        old.close()
    return client, release


def close_clients() -> None:
    """Закрыть клиенты пула — при остановке службы (после пула шлюза) и в тестах."""
    with _clients_lock:
        clients = _pinned.drain()
    for client in clients:
        client.close()


class ProviderTimeout(ProviderError):
    """Провайдер не ответил вовремя (агенту — 504, а не 502)."""

    def __init__(self, *, delivery: str = "not_sent") -> None:
        super().__init__("провайдер не ответил вовремя", delivery=delivery)


class ProviderLimit(ProviderError):
    def __init__(self) -> None:
        super().__init__("превышен предел размера ответа провайдера")


def _wire_secrets(secrets: tuple[str, ...]) -> list[bytes]:
    """Секреты и их вид внутри строки JSON. Длинные первыми: «Bearer <токен>» убирается целиком, а не оставляет
    «Bearer ***»."""
    return rust.agent_secrets(secrets)


def _passed_headers(response: httpx.Response, passed: tuple[str, ...], secrets: list[bytes]) -> dict[str, str]:
    return rust.agent_passed_headers(response.headers, passed, secrets)


def _pin(url: str, target: Target) -> tuple[httpx.URL, dict[str, str], dict[str, str]]:
    """Адрес запроса → тот же адрес с проверенным IP, заголовок Host и SNI — имя. Имя или порт не те, что проверены, —
    ValueError: запрос иначе ушёл бы на адрес, проверенный для другого имени."""
    check_url(url)
    return rust.agent_pin(httpx.URL(url), target)


def abort_response(response: httpx.Response) -> None:
    """Прерывает чтение в другом потоке, пока соединение принадлежит этому ответу."""
    if response.is_closed:
        return
    stream = response.extensions.get("network_stream")
    sock = stream.get_extra_info("socket") if stream is not None else None
    if sock is None or sys.platform == "win32":
        response.close()
        return
    try:
        # Метод socket, а не SSLSocket: тот обнулил бы _sslobj под читающим потоком.
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class Upstream:
    """Ответ провайдера: код, разрешённые заголовки и тело — строками потока или байтами. owns_client — клиент свой
    (тесты с transport) и закрывается с ответом; клиент пула общий и не закрывается. release — конец ответа для
    ограниченного пула проверенных адресов (_lease)."""

    def __init__(
        self, client: httpx.Client, response: httpx.Response, secrets: tuple[str, ...], passed: tuple[str, ...] = _PASSED,
        *, owns_client: bool, release: Callable[[], None] | None = None,
    ):
        self._client = client
        self._owns_client = owns_client
        self._release = release
        self._response = response
        self._lock = threading.Lock()
        self._closed = False
        self._secrets = _wire_secrets(secrets)
        self.status = response.status_code
        self.headers = _passed_headers(response, passed, self._secrets)

    def lines(self) -> Iterator[str]:
        try:
            yield from bounded_lines(self._response.iter_bytes(), response_bytes=RESPONSE_BYTES,
                                     event_bytes=EVENT_BYTES, max_lines=EVENT_LINES, secrets=self._secrets)
        except ResponseLimit:
            raise ProviderLimit() from None
        except httpx.TimeoutException:
            raise ProviderTimeout() from None
        except (httpx.HTTPError, httpx.StreamError):
            raise ProviderError("соединение с провайдером оборвалось") from None

    def read(self, limit: int, *, strict: bool = False) -> bytes:
        """Тело до limit байт — ответ без потока или ошибка провайдера; ключ подключения и вход агента по подписке, если
        провайдер их повторил, — прочь."""
        try:
            try:
                return native_body(self._response.iter_bytes(), limit, strict, self._secrets)
            except OverflowError:
                raise ProviderLimit() from None
        except httpx.TimeoutException:
            raise ProviderTimeout() from None
        except (httpx.HTTPError, httpx.StreamError):
            raise ProviderError("соединение с провайдером оборвалось") from None

    def abort(self) -> None:
        """Агент ушёл: оборвать ответ из другого потока. Поток, который ждёт молчащего провайдера, получает обрыв сразу, а
        не через 300 с; соединение с недочитанным ответом httpx закрывает, в пул оно не возвращается. После close и
        после конца ответа (httpx отметил закрытие раньше, чем вернул соединение в пул) — ничего: соединение уже могло
        уйти другому запросу.

        Linux: shutdown сокета будит recv другого потока (close — нет), а закрывает всё сам поток чтения: состояние httpx
        из чужого потока не трогается. Windows: shutdown не будит select, будит только закрытие сокета — response.close,
        как «Остановить» в cloud.send; сокет там закрывается последним, после отметок httpx о закрытии."""
        with self._lock:
            if not self._closed:
                abort_response(self._response)

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self._response.close()
        if self._owns_client:
            self._client.close()
        if self._release is not None:
            self._release()


_REACH_TIMEOUT = httpx.Timeout(10.0)


def reach(base_url: str, *, transport: httpx.BaseTransport | None = None) -> int:
    """Самопроверка агента (маршрут …/v1/cleaner/check): доступен ли провайдер. GET по адресу подключения без тела, без
    ключа и без заголовков агента — провайдеру не уходит ничего, кроме самого обращения. Код ответа — любой HTTP-ответ
    значит, что узел доступен; нет ответа — ProviderError или ProviderTimeout."""
    check_url(base_url)
    client = httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_REACH_TIMEOUT,
                          verify=urlsplit(base_url).scheme != "http")
    try:
        with client, client.stream("GET", base_url) as response:
            return response.status_code
    except httpx.TimeoutException:
        raise ProviderTimeout() from None
    except httpx.HTTPError:
        raise ProviderError("соединение с провайдером не удалось") from None


def _pinned_client(
    url: str, target: Target, transport: httpx.BaseTransport | None,
) -> tuple[httpx.Client, Callable[[], None]]:
    """Клиент проверенного адреса и его release: свой клиент тестов закрывается, клиент пула отпускается."""
    if transport is not None:
        client = httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_TIMEOUT)
        return client, client.close
    return _lease(url, target.address)


def get(
    url: str, headers: dict[str, str], target: Target, *, limit: int, transport: httpx.BaseTransport | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """GET без потока по проверенному адресу (pinned.Target) — список моделей и самопроверка ключа client. Ответ — код,
    разрешённые заголовки и тело до limit байт (больше — ProviderLimit); Authorization клиента, если провайдер его
    повторил, — прочь. Переадресации не выполняются."""
    pinned, sent, extensions = rust.agent_route(url, "", headers, target)
    client, release = _pinned_client(url, target, transport)
    try:
        request = client.build_request("GET", pinned, headers=sent, extensions=extensions, timeout=_REACH_TIMEOUT)
        response = client.send(request, stream=True)
        try:
            return rust.agent_models_response(response, headers, _PASSED, limit)
        finally:
            response.close()
    except httpx.TimeoutException:
        raise ProviderTimeout() from None
    except (httpx.HTTPError, httpx.StreamError):
        raise ProviderError("соединение с провайдером не удалось") from None
    finally:
        release()


def forward(
    out: AgentOutgoing, connection: Connection, state: ChatState, settings: Settings, *,
    passed: tuple[str, ...] = _PASSED, transport: httpx.BaseTransport | None = None, target: Target | None = None,
) -> Upstream:
    """passed — заголовки ответа провайдера, которые уходят агенту (по протоколу). target — проверенный адрес провайдера,
    присланного клиентом (pinned.public_target): соединение — с его IP, SNI и Host — имя из адреса подключения."""
    url, query, headers, secrets = rust.agent_outbound(out, connection, state, settings)
    pinned, headers, extensions = rust.agent_route(url, query, headers, target)
    release: Callable[[], None] | None = None
    if target is not None:
        client, release = _pinned_client(url, target, transport)
    elif transport is not None:
        client = httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_TIMEOUT,
                              verify=urlsplit(url).scheme != "http")
        release = client.close
    else:
        client = _client(url)
    try:
        try:
            request = client.build_request("POST", pinned, content=out.body, headers=headers, extensions=extensions)
            response = client.send(request, stream=True)
        except httpx.HTTPError as exc:
            raise rust.agent_forward_error(exc, httpx) from None
        try:
            rust.agent_check_status(response.status_code, True)
            return Upstream(client, response, secrets, passed, owns_client=False, release=release)
        except BaseException:
            response.close()
            raise
    except BaseException:
        if release is not None:
            release()
        raise
