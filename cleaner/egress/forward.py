"""Отправка запроса шлюза агентов (спецификация 2026-10-28, разделы 5, 8.9, 9.1): AgentOutgoing из ядра → провайдер,
поток байтов ответа → обратно, без разбора.

Принимает только AgentOutgoing, собранный pipeline (SEC-1), и сам повторяет проверку утечек по новым и служебным строкам
(SEC-2). Ключ — подключения Cleaner по его способу; ключи агента сюда не доходят: заголовки отобрал pipeline. HTTPS, кроме
петли (SEC-13); переадресации и повторы не выполняются, прокси из окружения не читается. Тело запроса, ответ и ключ не
попадают ни в логи, ни в сообщения об ошибках."""
from __future__ import annotations

import socket
import json
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from urllib.parse import urlsplit

import httpx

from cleaner.core.pipeline import AgentOutgoing, agent_transport, checked_leaks
from cleaner.core.agent import coverage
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
_clients: dict[str, httpx.Client] = {}
_clients_lock = threading.Lock()
# Клиенты проверенных адресов ключа client — отдельно и с пределом: адрес выбирает пользователь Studio, и каждое новое
# имя или IP (wildcard DNS, сеть доставки) иначе добавляло бы клиент со своим SSL-контекстом навсегда.
PINNED_CLIENTS = 64


@dataclass
class _Lease:
    client: httpx.Client
    users: int = 0              # идущие запросы и ответы: вытесненный клиент закрывается после последнего
    evicted: bool = False


_pinned: OrderedDict[str, _Lease] = OrderedDict()           # старые первыми


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return parts.scheme, f"{parts.scheme}://{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}"


def _new_client(scheme: str) -> httpx.Client:
    # Cookie провайдера (__cf_bm и другие) не хранятся: общий клиент отдал бы их запросам других агентов и входов.
    return httpx.Client(
        trust_env=False, follow_redirects=False, timeout=_TIMEOUT, limits=_LIMITS,
        verify=scheme != "http",  # HTTP разрешён только на петле: TLS и загрузка CA ему не нужны.
        cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
    )


def _client(url: str) -> httpx.Client:
    scheme, origin = _origin(url)
    with _clients_lock:
        client = _clients.get(origin)
        if client is None:
            client = _clients[origin] = _new_client(scheme)
        return client


def _lease(url: str, address: str) -> tuple[httpx.Client, Callable[[], None]]:
    """Клиент проверенного адреса (pinned.Target) и release — один раз по концу запроса или ответа. Пул httpx сверяет
    соединения по адресу запроса, а он тогда — IP, поэтому клиент — на имя и адрес: соединение с SNI одного имени не
    достаётся другому, смена адреса не берёт старое. Сверх PINNED_CLIENTS вытесняется давно не нужный: свободный
    закрывается сразу, занятый — своим последним release (close оборвал бы идущий поток)."""
    scheme, origin = _origin(url)
    origin = f"{origin}@{address}"
    with _clients_lock:
        lease = _pinned.get(origin)
        if lease is None:
            lease = _pinned[origin] = _Lease(_new_client(scheme))
        _pinned.move_to_end(origin)
        lease.users += 1
        idle = []
        while len(_pinned) > PINNED_CLIENTS:
            _, old = _pinned.popitem(last=False)
            old.evicted = True
            if old.users == 0:
                idle.append(old.client)
    for client in idle:
        client.close()
    released = False

    def release() -> None:
        nonlocal released
        with _clients_lock:
            if released:
                return
            released = True
            lease.users -= 1
            close = lease.evicted and lease.users == 0
        if close:
            lease.client.close()

    return lease.client, release


def close_clients() -> None:
    """Закрыть клиенты пула — при остановке службы (после пула шлюза) и в тестах."""
    with _clients_lock:
        clients = [*_clients.values(), *(lease.client for lease in _pinned.values())]
        _clients.clear()
        _pinned.clear()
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
    if rust is not None:
        return rust.agent_secrets(secrets)
    raw_secrets = {secret for secret in secrets if secret}
    wire_secrets = raw_secrets | {json.dumps(secret, ensure_ascii=ascii_only)[1:-1]
                                  for secret in raw_secrets for ascii_only in (False, True)}
    return sorted((secret.encode("utf-8") for secret in wire_secrets), key=len, reverse=True)


def _passed_headers(response: httpx.Response, passed: tuple[str, ...], secrets: list[bytes]) -> dict[str, str]:
    if rust is not None:
        return rust.agent_passed_headers(response.headers, passed, secrets)
    headers = {}
    for name in passed:
        if name in response.headers:
            value = response.headers[name]
            for secret in secrets:
                value = value.replace(secret.decode("utf-8"), "***")
            headers[name] = value
    return headers


def _pin(url: str, target: Target) -> tuple[httpx.URL, dict[str, str], dict[str, str]]:
    """Адрес запроса → тот же адрес с проверенным IP, заголовок Host и SNI — имя. Имя или порт не те, что проверены, —
    ValueError: запрос иначе ушёл бы на адрес, проверенный для другого имени."""
    check_url(url)
    parsed = httpx.URL(url)
    port = 443 if parsed.port is None else parsed.port
    if not 1 <= port <= 65535 or parsed.fragment:
        raise ValueError("invalid upstream")
    if parsed.scheme != "https" or parsed.raw_host.decode("ascii").lower() != target.host or port != target.port:
        raise ValueError("адрес запроса не совпадает с проверенным адресом провайдера")
    name = f"[{target.host}]" if ":" in target.host else target.host
    host = name if port == 443 else f"{name}:{port}"
    return parsed.copy_with(host=target.address), {"Host": host}, {"sni_hostname": target.host}


def _utf8_prefix(data: bytes, limit: int) -> bytes:
    """Keep an incomplete final character out of a size-limited provider error."""
    data = data[:limit]
    if data and data[-1] >= 128:
        start = len(data) - 1
        while start > 0 and data[start] & 0xC0 == 0x80:
            start -= 1
        try:
            data[start:].decode("utf-8")
        except UnicodeDecodeError as exc:
            if exc.reason == "unexpected end of data":
                return data[:start]
    return data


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
        raw = bytearray()
        read_limit = limit + (1 if strict else max(map(len, self._secrets), default=0))
        try:
            if rust is not None:
                try:
                    return native_body(self._response.iter_bytes(), limit, strict, self._secrets)
                except OverflowError:
                    raise ProviderLimit() from None
            for chunk in self._response.iter_bytes():
                raw.extend(chunk[:read_limit - len(raw)])
                if len(raw) >= read_limit:
                    break
        except httpx.TimeoutException:
            raise ProviderTimeout() from None
        except (httpx.HTTPError, httpx.StreamError):
            raise ProviderError("соединение с провайдером оборвалось") from None
        if strict and len(raw) > limit:
            raise ProviderLimit()
        if not self._secrets:
            return bytes(raw) if strict else _utf8_prefix(bytes(raw), limit)
        # Запас нужен только для распознавания секрета, пересекающего исходную границу.
        # После сокращения заменой он не должен подтянуть в вывод хвост следующего секрета.
        parts, copied = [], 0
        positions = [raw.find(secret) for secret in self._secrets]
        while any(0 <= start < limit for start in positions):
            start, index = min((start, index) for index, start in enumerate(positions) if start >= 0)
            if start >= copied:
                parts.extend((raw[copied:start], b"***"))
            copied = max(copied, start + len(self._secrets[index]))
            positions[index] = raw.find(self._secrets[index], start + 1)
        parts.append(raw[copied:limit])
        result = b"".join(parts)
        return result[:limit] if strict else _utf8_prefix(result, limit)

    def abort(self) -> None:
        """Агент ушёл: оборвать ответ из другого потока. Поток, который ждёт молчащего провайдера, получает обрыв сразу, а
        не через 300 с; соединение с недочитанным ответом httpx закрывает, в пул оно не возвращается. После close и
        после конца ответа (httpx отметил закрытие раньше, чем вернул соединение в пул) — ничего: соединение уже могло
        уйти другому запросу.

        Linux: shutdown сокета будит recv другого потока (close — нет), а закрывает всё сам поток чтения: состояние httpx
        из чужого потока не трогается. Windows: shutdown не будит select, будит только закрытие сокета — response.close,
        как «Остановить» в cloud.send; сокет там закрывается последним, после отметок httpx о закрытии."""
        with self._lock:
            if self._closed or self._response.is_closed:
                return
            stream = self._response.extensions.get("network_stream")
            sock = stream.get_extra_info("socket") if stream is not None else None
            if sock is None or sys.platform == "win32":        # без сокета — transport тестов
                self._response.close()
                return
            try:
                # Метод socket, а не SSLSocket: тот обнулил бы _sslobj под читающим потоком.
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass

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
    pinned, host, extensions = _pin(url, target)
    client, release = _pinned_client(url, target, transport)
    try:
        if rust is not None:
            secrets = _wire_secrets(tuple(rust.agent_login_values(headers)))
            sent = rust.agent_pinned_headers(headers, host)
        else:
            logins = [value for name, value in headers.items() if name.lower() == "authorization"]
            secrets = _wire_secrets((*logins, *(login.partition(" ")[2].strip() for login in logins)))
            sent = {name: value for name, value in headers.items() if name.lower() != "host"} | host
        request = client.build_request("GET", pinned, headers=sent, extensions=extensions, timeout=_REACH_TIMEOUT)
        response = client.send(request, stream=True)
        try:
            if 300 <= response.status_code < 400:
                raise ProviderError("провайдер ответил переадресацией — она не выполняется", status=response.status_code)
            if rust is not None:
                try:
                    raw = native_body(response.iter_bytes(), limit)
                except OverflowError:
                    raise ProviderLimit() from None
            else:
                raw = bytearray()
                for chunk in response.iter_bytes():
                    raw.extend(chunk)
                    if len(raw) > limit:
                        raise ProviderLimit()
        finally:
            response.close()
        for secret in secrets:
            raw = raw.replace(secret, b"***")
        return response.status_code, _passed_headers(response, _PASSED, secrets), bytes(raw)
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
    if not isinstance(out, AgentOutgoing):
        raise TypeError("egress.forward принимает только AgentOutgoing, собранный pipeline")
    if rust is not None:
        query, checked = rust.agent_recheck(out)
    else:
        query, transport_checked = agent_transport(out.query, out.headers, out.path)
        protocol = out.protocol or ("anthropic" if "/messages" in out.path else "responses" if "/responses" in out.path else "chat")
        body_checked = coverage.checked(json.loads(out.body), protocol, out.frozen)
        checked = (*out.checked, *transport_checked, *body_checked)
    leaks = checked_leaks(checked, state, settings)
    if leaks:
        raise LeakDetected(len(leaks))
    check_url(connection.base_url)
    url = f"{connection.base_url.rstrip('/')}{out.path}"
    headers = {**dict(out.headers), **_headers(connection)}
    extensions: dict[str, str] = {}
    release: Callable[[], None] | None = None
    if target is not None:
        pinned, host, extensions = _pin(url, target)
        if query:
            pinned = pinned.copy_with(query=query.encode("ascii"))
        if rust is not None:
            headers = rust.agent_pinned_headers(headers, host)
        else:
            headers = {name: value for name, value in headers.items() if name.lower() != "host"} | host
        client, release = _pinned_client(url, target, transport)
    else:
        pinned = url + (f"?{query}" if query else "")
        if transport is not None:
            client = httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_TIMEOUT,
                                 verify=urlsplit(url).scheme != "http")
            release = client.close
        else:
            client = _client(url)
    try:
        request = client.build_request("POST", pinned, content=out.body, headers=headers, extensions=extensions)
        response = client.send(request, stream=True)
    except httpx.TimeoutException as exc:
        if release is not None:
            release()
        delivery = "unknown" if isinstance(exc, (httpx.ReadTimeout, httpx.WriteTimeout)) else "not_sent"
        raise ProviderTimeout(delivery=delivery) from None
    except httpx.HTTPError as exc:
        if release is not None:
            release()
        delivery = "unknown" if isinstance(exc, (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError)) else "not_sent"
        raise ProviderError("соединение с провайдером не удалось", delivery=delivery) from None
    except BaseException:
        if release is not None:
            release()
        raise
    if 300 <= response.status_code < 400:
        response.close()
        if release is not None:
            release()
        raise ProviderError("провайдер ответил переадресацией — она не выполняется", status=response.status_code,
                            delivery="responded")
    agent = dict(out.headers).get("authorization", "")        # вход агента по подписке
    return Upstream(client, response, (connection.api_key, agent, agent.partition(" ")[2].strip()), passed, owns_client=False,
                    release=release)
