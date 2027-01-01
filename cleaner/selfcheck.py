"""Самопроверка: подложенные значения должны быть скрыты и возвращены."""
from __future__ import annotations

from collections.abc import Callable

from cleaner.core.pipeline import sanitize
from cleaner.core.restore import restore
from cleaner.core.types import ChatState, Settings
from cleaner.native import rust

SECRET = "Zx9!kLm2#Qp"
TEXT = (
    "Сотрудник KONTORA\\sidorov (p.sidorov@kontora-test.ru, +7 (900) 555-01-02) пишет с узла "
    "ws-0142.office.kontora-test.ru, адрес 10.20.30.40, шлюз 10.20.30.1. "
    f"ИНН 7707083893. Password={SECRET}; профиль C:\\Users\\sidorov\\AppData."
)
CANARIES = (
    "KONTORA", "sidorov", "p.sidorov@kontora-test.ru", "+7 (900) 555-01-02",
    "ws-0142.office.kontora-test.ru", "kontora-test.ru", "10.20.30.40", "10.20.30.1",
    "7707083893", SECRET,
)


def run(report: Callable[[str], None]) -> int:
    """0 — все подложенные значения скрыты и возвращены; 1 — нет. Строки отчёта уходят в report."""
    state = ChatState(chat_id="selfcheck", net_key=bytes(32))
    return rust.cleaning_selfcheck(state, Settings(), TEXT, SECRET, CANARIES, (sanitize, restore, report))
