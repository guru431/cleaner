"""Клиент шлюза сервера: чат-запросы локальной модели и распознавание страниц — службой ocr-ru или моделью зрения
с ответом OpenAI (разделы 9 и 11).

Единственный, кроме egress, модуль пакета с сетевой библиотекой (SEC-1). Адрес — петлевой, частный
или явно доверенный (SEC-12). Прокси из окружения не используется: запрос с данными чата уходит только
по заданному адресу.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from cleaner.core.detect.llm import CompletionError
from cleaner.native import rust

OCR_MODEL = "ocr-ru"
OCR_TIMEOUT = 1300.0                    # у сквозного маршрута шлюза — 1260 с (CURRENT-STATE.md vLLM)
_BODY_BYTES = 32 * 1024 * 1024


class LocalLLMError(CompletionError):
    """Шлюз недоступен, отказал или ответил не по правилам."""


@dataclass(frozen=True)
class LocalLLMConfig:
    base_url: str          # OpenAI-совместимый адрес до /v1, например http://127.0.0.1:30000/v1
    model: str
    api_key: str
    # Шлюз llm_routers (local-gateway) держит запрос local-chat, пока модель возвращается на карту после слота по требованию
    # (распознавание скана снимает её) — до 420 с; клиент ждёт дольше.
    timeout: float = 450.0
    ocr_model: str = ""    # модель зрения с ответом OpenAI на маршруте /pages/ocr; пусто — служба ocr-ru

    def __repr__(self) -> str:          # ключ не попадает ни в логи, ни в тексты исключений
        return f"LocalLLMConfig(base_url={self.base_url!r}, model={self.model!r}, ocr_model={self.ocr_model!r})"


def is_loopback(url: str) -> bool:
    return rust.local_loopback(urlsplit(url).hostname or "")


def check_address(url: str, trusted: frozenset[str]) -> None:
    """SEC-12: только петлевой, частный или доверенный адрес. ValueError с причиной, если нет.
    Логин и пароль в адресе — тоже отказ: адрес уходит владельцам ключей в /api/v1, а httpx по ним заменил бы
    Bearer с ключом шлюза на Basic, и шлюз ответил бы 401."""
    rust.agent_checked_url(url, trusted, urlsplit, httpx)


class LocalLLM(rust.LocalGateway):
    """Адаптер HTTP для запросов локальной модели и распознавания страниц."""

    def __init__(
        self, config: LocalLLMConfig, transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.config = config
        self._sleep = sleep
        self._test_transport = transport is not None
        self._client = httpx.Client(
            transport=transport, trust_env=False, follow_redirects=False,
            headers={"Authorization": f"Bearer {config.api_key}"},
        )

    def _post(self, url: str, body: dict, timeout: float) -> tuple[int, bytes, str]:
        try:
            with self._client.stream("POST", url, json=body, timeout=httpx.Timeout(30, read=timeout)) as response:
                return rust.local_reply(response, _BODY_BYTES, LocalLLMError)
        except httpx.TimeoutException:
            raise LocalLLMError("unavailable", "локальная модель не ответила вовремя") from None
        except httpx.HTTPError:
            raise LocalLLMError("unavailable", "локальная модель недоступна") from None

    def answer_stream(self, messages, *, max_tokens, cancel, outcome, on_open):
        """Explicit local consultation, bounded SSE with the same cancellation contract as cloud answers."""
        from cleaner.egress.forward import abort_response
        if cancel.is_set():
            return
        body = rust.local_request(self.config.model, messages, max_tokens, True, None)
        # Streaming consultation owns the connection it may have to interrupt from a different thread.
        client_scope = nullcontext(self._client) if self._test_transport else httpx.Client(
            trust_env=False, follow_redirects=False, headers=self._client.headers,
        )
        try:
            with client_scope as client, client.stream(
                "POST", f"{self._base}/chat/completions", json=body, timeout=httpx.Timeout(30, read=self.config.timeout),
            ) as response:
                on_open(lambda: abort_response(response))
                yield from rust.ModelAnswer.from_response(response, "local", cancel, outcome, "")
        except (httpx.HTTPError, httpx.StreamError):
            if not cancel.is_set():
                raise LocalLLMError("unavailable", "локальная модель недоступна") from None
