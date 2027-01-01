"""Выход к облачным моделям (раздел 10): единственное место пакета, кроме local_llm.py, с сетевой библиотекой (SEC-1)."""
from __future__ import annotations

from cleaner.native import rust


class ProviderError(Exception):
    """Провайдер отказал или поток оборвался.

    str() — постоянное объяснение с кодом ответа и видом ошибки провайдера: его можно хранить и показывать
    (FR-8.9). detail — сообщение самого провайдера без ключа: оно может повторять текст запроса, поэтому
    не записывается ни в базу открыто, ни в журнал, а показывается только при проверке подключения.
    """

    def __init__(self, reason: str = "", *, status: int | None = None, kind: str = "", detail: str = "",
                 delivery: str = "not_sent"):
        message, kind = rust.provider_reason(reason, status, kind)
        super().__init__(message)
        self.status, self.kind, self.detail = status, kind, detail
        self.delivery = delivery


class StreamEnd(Exception):
    """Провайдер сообщил о конце ответа."""
