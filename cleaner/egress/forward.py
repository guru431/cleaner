"""Отправка запроса шлюза агентов (спецификация 2026-10-28, разделы 5, 8.9, 9.1): AgentOutgoing из ядра → провайдер,
поток байтов ответа → обратно, без разбора.

Принимает только AgentOutgoing, собранный pipeline (SEC-1), и сам повторяет проверку утечек по новым и служебным строкам
(SEC-2). Ключ — подключения Cleaner по его способу; ключи агента сюда не доходят: заголовки отобрал pipeline. HTTPS, кроме
петли (SEC-13); переадресации и повторы не выполняются, прокси из окружения не читается. Тело запроса, ответ и ключ не
попадают ни в логи, ни в сообщения об ошибках."""
from __future__ import annotations

import socket
import sys
from collections.abc import Callable
from http.cookiejar import CookieJar, DefaultCookiePolicy
from urllib.parse import urlsplit

import httpx

from cleaner.core.pipeline import AgentOutgoing, checked_leaks
from cleaner.core.types import ChatState, Settings
from cleaner.egress import ProviderError
from cleaner.egress.cloud import Connection, LeakDetected, _checked_url
from cleaner.egress.pinned import Target
from cleaner.egress.streaming import EVENT_BYTES, RESPONSE_BYTES
from cleaner.native import rust

_TIMEOUT = httpx.Timeout(30.0, read=300.0)          # агент с рассуждениями молчит минутами до первого слова
_PASSED = ("content-type", "request-id", "retry-after")      # заголовки провайдера агенту, если протокол не задал свои
_LIMITS = httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=60.0)
EVENT_LINES = 32_768

# Соединения с провайдером переиспользуются (замер 30.10.2026: установка TLS — 0,19–0,43 с на ход агента). Клиент — на
# источник scheme://host:port, общий для потоков пула шлюза. Вход агента по подписке — заголовок запроса, не клиента.
_pinned = rust.AgentPool()
_clients: dict[str, httpx.Client] = _pinned.shared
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
    return _pinned.client(urlsplit(url), _new_client)


def _lease(url: str, address: str) -> tuple[httpx.Client, Callable[[], None]]:
    """Клиент проверенного адреса (pinned.Target) и release — один раз по концу запроса или ответа. Пул httpx сверяет
    соединения по адресу запроса, а он тогда — IP, поэтому клиент — на имя и адрес: соединение с SNI одного имени не
    достаётся другому, смена адреса не берёт старое. Сверх PINNED_CLIENTS вытесняется давно не нужный: свободный
    закрывается сразу, занятый — своим последним release (close оборвал бы идущий поток)."""
    return _pinned.acquire(urlsplit(url), address, _new_client, PINNED_CLIENTS)


def close_clients() -> None:
    """Закрыть клиенты пула — при остановке службы (после пула шлюза) и в тестах."""
    _pinned.close()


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


def _pin(url: str, target: Target) -> tuple[httpx.URL, dict[str, str], dict[str, str]]:
    """Адрес запроса → тот же адрес с проверенным IP, заголовок Host и SNI — имя. Имя или порт не те, что проверены, —
    ValueError: запрос иначе ушёл бы на адрес, проверенный для другого имени."""
    return rust.agent_pin(_checked_url(url), target)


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


# Rust владеет ответом и освобождает клиент пула даже при ошибке закрытия.
Upstream = rust.Upstream

_REACH_TIMEOUT = httpx.Timeout(10.0)


def reach(base_url: str, *, transport: httpx.BaseTransport | None = None) -> int:
    """Самопроверка агента (маршрут …/v1/cleaner/check): доступен ли провайдер. GET по адресу подключения без тела, без
    ключа и без заголовков агента — провайдеру не уходит ничего, кроме самого обращения. Код ответа — любой HTTP-ответ
    значит, что узел доступен; нет ответа — ProviderError или ProviderTimeout."""
    return rust.agent_reach(base_url, transport)


def _probe(url: httpx.URL, transport: httpx.BaseTransport | None, verify: bool) -> int:
    with httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_REACH_TIMEOUT,
                      verify=verify) as client:
        with client.stream("GET", url) as response:
            return response.status_code


def _test_client(url: str, transport: httpx.BaseTransport, pinned: bool) -> httpx.Client:
    return httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_TIMEOUT,
                        verify=pinned or urlsplit(url).scheme != "http")


def _send(client, endpoint, headers, extensions, content=None) -> httpx.Response:
    if content is None:
        request = client.build_request("GET", endpoint, headers=headers, extensions=extensions, timeout=_REACH_TIMEOUT)
    else:
        request = client.build_request("POST", endpoint, content=content, headers=headers, extensions=extensions)
    return client.send(request, stream=True)


def get(
    url: str, headers: dict[str, str], target: Target, *, limit: int, transport: httpx.BaseTransport | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """GET без потока по проверенному адресу (pinned.Target) — список моделей и самопроверка ключа client. Ответ — код,
    разрешённые заголовки и тело до limit байт (больше — ProviderLimit); Authorization клиента, если провайдер его
    повторил, — прочь. Переадресации не выполняются."""
    return rust.agent_get(url, headers, target, limit, transport)


def forward(
    out: AgentOutgoing, connection: Connection, state: ChatState, settings: Settings, *,
    passed: tuple[str, ...] = _PASSED, transport: httpx.BaseTransport | None = None, target: Target | None = None,
) -> Upstream:
    """passed — заголовки ответа провайдера, которые уходят агенту (по протоколу). target — проверенный адрес провайдера,
    присланного клиентом (pinned.public_target): соединение — с его IP, SNI и Host — имя из адреса подключения."""
    return rust.agent_forward(out, connection, state, settings, passed, transport, target)
