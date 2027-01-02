"""Адаптеры протоколов: тело запроса из OutgoingContext и разбор событий потокового ответа."""
from __future__ import annotations

from cleaner.native import rust

provider_error = rust.agent_provider_error
