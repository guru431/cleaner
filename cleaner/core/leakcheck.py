"""Проверка утечек: нет ли в тексте, который уходит наружу, известных оригиналов."""
from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass

from cleaner.core import surrogates
from cleaner.core.entities import ops
from cleaner.core.types import ChatState, DictEntry, EntityType, Policy, Settings
from cleaner.native import rust


@dataclass(frozen=True)
class Leak:
    start: int
    end: int
    entity_id: str | None      # None — значение из словаря организации


_Entities = tuple[tuple[str, ...], tuple[EntityType, ...], tuple[str | tuple[str, ...], ...]]  # id, тип, одиночная форма или несколько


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
    # Три кортежа, а не кортеж на сущность: кортежи строк сборщик мусора не отслеживает, и тысячи кортежей подписи в
    # памяти не удлиняют каждую полную сборку.
    values = state.entities.values()
    entities: _Entities = (
        tuple([entity.id for entity in values]), tuple([entity.type for entity in values]),
        tuple([entity.forms[0] if len(entity.forms) == 1 else tuple(entity.forms) for entity in values]),
    )
    rest = (
        tuple(settings.always),
        frozenset(type_ for type_, policy in settings.policies.items() if policy is Policy.OFF),
        ops.open_values(state, settings),
    )
    with _indexes_lock:
        cached = _indexes.get(state.chat_id) if lease.active else None
        generation = _generation
    if cached is not None and cached[0][1:] == rest:
        before, index = cached[0][0], cached[1]
        if before == entities:
            with _indexes_lock:
                if state.chat_id in _indexes:
                    _indexes.move_to_end(state.chat_id)
            return index
        if not rest[0] and index.base_size < len(entities[0]) <= 2 * index.base_size and all(
            now[:index.base_size] == was[:index.base_size] for now, was in zip(entities, before)
        ):
            # Keep one immutable base and rebuild only its tail. A dictionary
            # must follow every chat spelling, so use the full build with one.
            rows = _native_rows(tuple(column[index.base_size:] for column in entities))
            index = index.extended(set(rest[2]), rows, set(rest[1]))
        else:
            index = _build(entities, *rest)
    else:
        index = _build(entities, *rest)
    with _indexes_lock:
        if generation != _generation or not lease.active:
            from cleaner.core.cache import clear_strings
            clear_strings()
            return index
        _indexes[state.chat_id] = ((entities, *rest), index)
        _indexes.move_to_end(state.chat_id)
        while len(_indexes) > _INDEXES:
            _indexes.popitem(last=False)
    return index


def _native_rows(entities):
    return [(owner, kind, (v,) if isinstance(v, str) else v) for owner, kind, v in zip(*entities)]


def _build(
    entities: _Entities, always: tuple[DictEntry, ...], off: frozenset[EntityType], open_values: frozenset[str],
) -> rust.Leaks:
    rows = _native_rows(entities)
    rows.extend((None, entry.type, (entry.value, *entry.aliases)) for entry in always)
    return rust.Leaks(set(open_values), rows, set(off))


def check(text: str, state: ChatState, settings: Settings) -> list[Leak]:
    index = _index(state, settings)
    return [Leak(*hit) for hit in index.check(text, surrogates._tables_of(state).native)]
