"""Отправка облачной модели (раздел 10.3): OutgoingContext из ядра → провайдер, фрагменты ответа → обратно.

Принимает только OutgoingContext, собранный pipeline (SEC-1), и сам повторяет проверку утечек (SEC-2).
Только текст: без инструментов, файлов и поиска провайдера (FR-8.8). HTTPS, кроме петли (SEC-13);
сертификаты проверяются, переадресации и повторы не выполняются, прокси из окружения не читается.
Тело запроса, ответ и ключ не попадают ни в логи, ни в сообщения об ошибках.
"""
from __future__ import annotations

import secrets
import threading
from collections.abc import Callable, Iterator
from urllib.parse import urlsplit

import httpx

from cleaner.core import leakcheck
from cleaner.core.pipeline import OutgoingContext
from cleaner.core.types import ChatState, Settings
from cleaner.egress import ProviderError
from cleaner.egress.protocols import anthropic, openai, responses
from cleaner.egress.streaming import EVENT_BYTES, RESPONSE_BYTES, bounded_lines, events
from cleaner.native import rust

PROTOCOLS = {"openai": openai, "anthropic": anthropic, "responses": responses}
# passthrough — доступ шлюза по подписке: ключа подключения нет, вход агента уже в заголовках запроса (раздел 9.4).
AUTH_STYLES = ("bearer", "x-api-key", "passthrough")
FORBIDDEN_EXTRA = rust.FORBIDDEN_EXTRA
# Узел адреса подключения → заголовок сессии, который провайдер требует: OpenCode Go без x-opencode-session отвечает
# 400 MissingSessionID по всем трём протоколам (проба 30.10.2026).
# Значение — UUID из отпечатка разговора или чата: постоянное в пределах разговора ради кэша промпта провайдера,
# своё у каждого субагента и ничего не говорит о самом разговоре. Заголовок агента с тем же именем заменяется.
SESSION_HEADERS: dict[str, str] = {"opencode.ai": "x-opencode-session"}
_ERROR_BYTES = 8192
_TIMEOUT = httpx.Timeout(30.0, read=180.0)          # модели с рассуждениями молчат минутами до первого слова


class LeakDetected(Exception):
    """В исходящем тексте найден оригинал: запрос не отправлен."""

    def __init__(self, count: int):
        super().__init__(f"в исходящем тексте найдено оригиналов: {count}")
        self.count = count


Connection = rust.Connection


def _checked_url(url: str) -> httpx.URL:
    return rust.agent_checked_url(url, None, urlsplit, httpx)


def check_url(url: str) -> None:
    """SEC-13: HTTPS для любого узла, HTTP — только для петли. ValueError с причиной.
    Логин и пароль в адресе — тоже отказ: httpx по ним заменил бы заголовок Authorization с ключом на Basic."""
    _checked_url(url)


check_extra_body = rust.agent_check_extra
session_headers = rust.provider_session


def _lines(chunks: Iterator[bytes]) -> Iterator[str]:
    """Bound decompressed bytes and each SSE line before decoding or parsing JSON."""
    return bounded_lines(chunks, response_bytes=RESPONSE_BYTES, event_bytes=EVENT_BYTES)


def _events(lines: Iterator[str]) -> Iterator[dict]:
    return events(lines, event_bytes=EVENT_BYTES)


def send(
    ctx: OutgoingContext, connection: Connection, state: ChatState | None, settings: Settings | None, *,
    cancel: threading.Event | None = None, transport: httpx.BaseTransport | None = None, outcome: dict | None = None,
    on_open: Callable[[Callable[[], None]], None] | None = None,
    before_send: Callable[[], None] | None = None,
) -> Iterator[str]:
    """Фрагменты ответа по мере получения. state — для проверки утечек (у проверки подключения его нет).
    outcome получает {"truncated": True}, если провайдер остановился по пределу длины ответа. on_open получает
    функцию, закрывающую соединение: «Остановить» прерывает и ожидание провайдера, который молчит."""
    protocol, url, headers, body = rust.cloud_outbound(ctx, connection, state, settings)
    key = connection.api_key
    if cancel is not None and cancel.is_set():
        return                                      # остановили, пока задание ждало в пуле: запрос не уходит
    # На разрешённом HTTP петли нет TLS: загрузка хранилища CA не нужна; HTTPS проверяется по-прежнему.
    with httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=_TIMEOUT,
                      verify=urlsplit(url).scheme != "http") as client:
        try:
            if cancel is not None and cancel.is_set():
                return
            if before_send is not None:
                before_send()
            with client.stream("POST", url, json=body, headers=headers) as response:
                if on_open is not None:
                    on_open(response.close)
                yield from rust.ModelAnswer.from_response(response, protocol, cancel, outcome, key)
        except httpx.TimeoutException:
            if cancel is not None and cancel.is_set():
                return
            raise ProviderError("провайдер не ответил вовремя") from None
        except (httpx.HTTPError, httpx.StreamError):
            if cancel is not None and cancel.is_set():
                return                              # соединение закрыла остановка
            raise ProviderError("соединение с провайдером не удалось или оборвалось") from None
