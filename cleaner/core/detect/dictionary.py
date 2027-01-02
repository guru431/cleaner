"""Словарь организации, известные значения чата, правила пользователя и его шаблоны."""
from __future__ import annotations

from functools import lru_cache

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.match import DIGIT_TYPES
from cleaner.core.types import STRICT_TYPES, EntityType, Span
from cleaner.native import rust

name = "dict"

PATTERN_TIMEOUT = 1.0   # секунд на один пользовательский шаблон
_CACHE = 8              # таблиц написаний в памяти (_compiled)
_indexes = rust.DictionaryCache(_CACHE, EntityType, STRICT_TYPES, DIGIT_TYPES)
_cache = _indexes.entries
clear_cache = _indexes.clear


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return _indexes.detect(text, ctx, PATTERN_TIMEOUT, DetectorError)


# --- падежные формы записей словаря (спецификация 5.4) ----------------------------------------
# Запись с отметкой «искать во всех падежах» ищется и в косвенных падежах единственного числа: «Смирновой Анне Петровне»,
# «по Проекту Полярис». Формы — варианты написания записи: одна замена, та же проверка утечек. Строятся по pymorphy3
# двумя способами: склоняются все слова (ФИО, «Красная площадь») и, кроме людей, только начало до первого
# существительного («улице Ленина», «Проекту Полярис»). Лишняя форма ничего не открывает — её просто нет в текстах.
# Слова в кавычках, сокращения прописными («ООО»), латиница и числа не склоняются.
INFLECTED_TYPES = frozenset(map(EntityType, rust.INFLECTED_TYPES))
inflected = lru_cache(maxsize=16384)(rust.dictionary_forms)
entry = rust.dictionary_entry
