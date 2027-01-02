"""Проверка утечек: нет ли в тексте, который уходит наружу, известных оригиналов."""
from __future__ import annotations

from cleaner.core import surrogates
from cleaner.core.types import ChatState, Settings
from cleaner.native import rust


Leak = rust.Leak


# Таблицы последней проверки каждого чата (не больше _INDEXES чатов, как STATE_CACHE шлюза): на 20 000 сущностях их
# сборка стоила 0,3 с на проверку, а запрос шлюза проверяет дважды (pipeline и egress). Подпись — копия всего, из чего
# они собраны: написаний сущностей по порядку, словаря, выключенных политикой типов, открытых значений; таблицы собираются
# из неё же, а не из изменяемых списков состояния. Подпись равна прежней — таблицы прежние; отличается только новыми
# сущностями в конце — к прежним таблицам добавляются их написания (как при сборке с начала); иначе — сборка с начала.
_INDEXES = 8
_indexes = rust.ChatIndexes(_INDEXES)


def forget_chat(chat_id: str) -> None:
    _indexes.forget(chat_id)


def _index(state: ChatState, settings: Settings) -> rust.Leaks:
    return _indexes.leaks(state, settings, _build)


def _build(open_values, rows, disabled) -> rust.Leaks:
    return rust.Leaks(open_values, rows, disabled)


def check(text: str, state: ChatState, settings: Settings) -> list[Leak]:
    index = _index(state, settings)
    return index.check(text, surrogates._tables_of(state).native)
