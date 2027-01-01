"""Словарь организации, известные значения чата, правила пользователя и его шаблоны."""
from __future__ import annotations

from functools import lru_cache

import regex

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.match import DIGIT_TYPES
from cleaner.core.types import STRICT_TYPES, DictEntry, EntityType, Span
from cleaner.native import rust

name = "dict"

PATTERN_TIMEOUT = 1.0   # секунд на один пользовательский шаблон
_CACHE = 8              # таблиц написаний в памяти (_compiled)
_indexes = rust.DictionaryCache(_CACHE)
_cache = _indexes.entries
# Нагрузка написания — номер пары (тип, источник): кортежи и таблицы из строк и чисел сборщик мусора не обходит.
_PAYLOADS = [(type_, source) for type_ in EntityType for source in (name, "manual")]
_PAYLOAD = {payload: number for number, payload in enumerate(_PAYLOADS)}
_DIGIT_KINDS = {_PAYLOAD[kind, name]: kind for kind in DIGIT_TYPES}


def clear_cache() -> None:
    _indexes.clear()


def _mode(type_: EntityType) -> str:
    return "strict" if type_ in STRICT_TYPES else "letters"


_COLUMNS = {kind: (_mode(kind), _PAYLOAD[kind, name], _PAYLOAD[kind, "manual"]) for kind in EntityType}


def detect(text: str, ctx: DetectContext) -> list[Span]:
    # Написания, режимы и нагрузки — тремя кортежами (_Key), а не кортежем на написание: ключи таблиц в памяти не
    # удлиняют каждую полную сборку мусора.
    forms = rust.dictionary_key(ctx, _COLUMNS)
    table = _indexes.compiled(forms, ctx.cache_lease, _DIGIT_KINDS)
    return rust.dictionary_scan(table, text, ctx.settings.patterns, _PAYLOADS, Span, PATTERN_TIMEOUT, DetectorError)


# --- падежные формы записей словаря (спецификация 5.4) ----------------------------------------
# Запись с отметкой «искать во всех падежах» ищется и в косвенных падежах единственного числа: «Смирновой Анне Петровне»,
# «по Проекту Полярис». Формы — варианты написания записи: одна замена, та же проверка утечек. Строятся по pymorphy3
# двумя способами: склоняются все слова (ФИО, «Красная площадь») и, кроме людей, только начало до первого
# существительного («улице Ленина», «Проекту Полярис»). Лишняя форма ничего не открывает — её просто нет в текстах.
# Слова в кавычках, сокращения прописными («ООО»), латиница и числа не склоняются.
INFLECTED_TYPES = frozenset({EntityType.PERSON, EntityType.ORG, EntityType.ADDRESS, EntityType.TERM})
_PIECE = regex.compile(r"«[^»]*»|“[^”]*”|„[^“”]*[“”]|\"[^\"]*\"|[^\W\d_]+(?:-[^\W\d_]+)*|.", regex.DOTALL)


@lru_cache(maxsize=16384)
def inflected(type_: EntityType, value: str) -> tuple[str, ...]:
    """Падежные формы значения, кроме него самого; () — тип не склоняется или склонять нечего."""
    if type_ not in INFLECTED_TYPES:
        return ()
    from cleaner.core.entities.names import _morph

    return tuple(rust.dictionary_variants(_PIECE.findall(value), type_ is EntityType.PERSON, _morph))


def entry(type_: EntityType, value: str, aliases: tuple[str, ...], inflect: bool) -> DictEntry:
    """Запись словаря для ядра: с отметкой «искать во всех падежах» к вариантам добавляются падежные формы значения и
    каждого варианта."""
    if not inflect:
        return DictEntry(type_, value, aliases)
    return DictEntry(type_, value, rust.dictionary_aliases(type_, value, aliases, inflected))
