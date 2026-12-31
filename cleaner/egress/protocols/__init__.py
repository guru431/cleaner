"""Адаптеры протоколов: тело запроса из OutgoingContext и разбор событий потокового ответа."""
from __future__ import annotations

from cleaner.egress import ProviderError
from cleaner.native import rust


def provider_error(error: object, status: int | None = None) -> ProviderError:
    """Ошибка из объекта провайдера: {"type": …, "message": …} или строка."""
    kind, message = rust.agent_error_details(error)
    return ProviderError(status=status, kind=kind, detail=message)
