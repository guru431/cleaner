"""Словарь организации, известные значения чата, правила пользователя и его шаблоны."""
from __future__ import annotations

import threading
from functools import lru_cache

import regex

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.match import DIGIT_TYPES
from cleaner.core.types import STRICT_TYPES, DictEntry, EntityType, Span
from cleaner.native import rust

name = "dict"

PATTERN_TIMEOUT = 1.0   # секунд на один пользовательский шаблон
_CACHE = 8              # таблиц написаний в памяти (_compiled)
_Key = tuple[tuple[str, ...], tuple[str, ...], tuple[int, ...]]    # написания, режимы, номера нагрузок

_cache: list[tuple[_Key, rust.Dictionary]] = []
_cache_lock = threading.Lock()
_generation = 0
# Нагрузка написания — номер пары (тип, источник): кортежи и таблицы из строк и чисел сборщик мусора не обходит.
_PAYLOADS = [(type_, source) for type_ in EntityType for source in (name, "manual")]
_PAYLOAD = {payload: number for number, payload in enumerate(_PAYLOADS)}
_DIGIT_KINDS = {_PAYLOAD[kind, name]: kind for kind in DIGIT_TYPES}


def clear_cache() -> None:
    global _generation
    with _cache_lock:
        _cache.clear()
        _generation += 1


def _mode(type_: EntityType) -> str:
    return "strict" if type_ in STRICT_TYPES else "letters"


_COLUMNS = {kind: (_mode(kind), _PAYLOAD[kind, name], _PAYLOAD[kind, "manual"]) for kind in EntityType}


def _compiled(forms: _Key, lease=None) -> rust.Dictionary:
    """Таблицы написаний — прежние, если написания те же, в том же порядке: сборка на тысячах сущностей чата стоила
    десятки миллисекунд на каждый проход очистки каждой строки. Ключ — сами написания (сравнение, а не хэш)."""
    with _cache_lock:
        generation = _generation
        allowed = lease is None or lease.active
        for i, (key, compiled) in enumerate(_cache) if allowed else ():
            if key == forms:
                _cache.append(_cache.pop(i))
                return compiled
        recent = _cache[-1] if allowed and _cache else None
    compiled = None
    if recent:
        key, previous = recent
        n = previous.base_size
        # Каждый ход дописывает несколько значений в конец большого словаря.
        # Для новых чисел нужна общая таблица выбора самого длинного номера.
        if (n < len(forms[0]) <= 2 * n and all(old[:n] == new[:n] for old, new in zip(key, forms))
                and not any(label in _DIGIT_KINDS for label in forms[2][n:])):
            compiled = previous.extended(*(column[n:] for column in forms))
    if compiled is None:
        compiled = rust.Dictionary(*forms, _DIGIT_KINDS)
    with _cache_lock:
        if generation != _generation or (lease is not None and not lease.active):
            from cleaner.core.cache import clear_strings
            clear_strings()
            return compiled
        _cache.append((forms, compiled))
        del _cache[:-_CACHE]
    return compiled


def detect(text: str, ctx: DetectContext) -> list[Span]:
    # Написания, режимы и нагрузки — тремя кортежами (_Key), а не кортежем на написание: ключи таблиц в памяти не
    # удлиняют каждую полную сборку мусора.
    forms = rust.dictionary_key(ctx, _COLUMNS)
    table = _compiled(forms, ctx.cache_lease)
    spans = [Span(start, end, *_PAYLOADS[payload]) for start, end, payload in table.find(text)]
    for pattern in ctx.settings.patterns:
        try:
            for m in regex.finditer(pattern.regex, text, timeout=PATTERN_TIMEOUT):
                if m.end() > m.start():
                    spans.append(Span(m.start(), m.end(), pattern.type, name))
        except TimeoutError as exc:
            raise DetectorError("Пользовательский шаблон выполняется слишком долго") from exc
    return spans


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
    forms = [form for written in (value, *aliases) for form in inflected(type_, written)]
    return DictEntry(type_, value, tuple(dict.fromkeys([*aliases, *forms])))
