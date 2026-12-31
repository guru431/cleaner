"""Проверка утечек: нет ли в тексте, который уходит наружу, известных оригиналов."""
from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass

from cleaner.core import surrogates
from cleaner.core.entities import ops
from cleaner.core.types import ChatState, Settings
from cleaner.native import rust


@dataclass(frozen=True)
class Leak:
    start: int
    end: int
    entity_id: str | None      # None — значение из словаря организации


# Таблицы последней проверки каждого чата (не больше _INDEXES чатов, как STATE_CACHE шлюза): на 20 000 сущностях их
# сборка стоила 0,3 с на проверку, а запрос шлюза проверяет дважды (pipeline и egress). Подпись — копия всего, из чего
# они собраны: написаний сущностей по порядку, словаря, выключенных политикой типов, открытых значений; таблицы собираются
# из неё же, а не из изменяемых списков состояния. Подпись равна прежней — таблицы прежние; отличается только новыми
# сущностями в конце — к прежним таблицам добавляются их написания (как при сборке с начала); иначе — сборка с начала.
_INDEXES = 8
_indexes: OrderedDict[str, tuple[tuple, rust.Leaks]] = OrderedDict()
_indexes_lock = threading.Lock()
_generation = 0


def forget_chat(chat_id: str) -> None:
    global _generation
    with _indexes_lock:
        _indexes.pop(chat_id, None)
        _generation += 1


def _index(state: ChatState, settings: Settings) -> rust.Leaks:
    from cleaner.core.cache import lease_of

    lease = lease_of(state)
    snapshot = rust.leak_snapshot(state, settings, ops.open_values(state, settings))
    with _indexes_lock:
        cached = _indexes.get(state.chat_id) if lease.active else None
        generation = _generation
    index, reused = rust.leak_update(snapshot, cached, _build)
    if reused:
        with _indexes_lock:
            if state.chat_id in _indexes:
                _indexes.move_to_end(state.chat_id)
        return index
    with _indexes_lock:
        if generation != _generation or not lease.active:
            from cleaner.core.cache import clear_strings
            clear_strings()
            return index
        _indexes[state.chat_id] = (snapshot, index)
        _indexes.move_to_end(state.chat_id)
        while len(_indexes) > _INDEXES:
            _indexes.popitem(last=False)
    return index


def _build(open_values, rows, disabled) -> rust.Leaks:
    return rust.Leaks(open_values, rows, disabled)


def check(text: str, state: ChatState, settings: Settings) -> list[Leak]:
    index = _index(state, settings)
    return [Leak(*hit) for hit in index.check(text, surrogates._tables_of(state).native)]
