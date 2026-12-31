"""Словарь организации, известные значения чата, правила пользователя и его шаблоны."""
from __future__ import annotations

import threading
from functools import lru_cache
from os.path import commonprefix
from typing import Protocol

import regex

from cleaner.core.detect.base import DetectContext, DetectorError
from cleaner.core.match import DIGIT_TYPES, Digits, Forms
from cleaner.core.types import STRICT_TYPES, DictEntry, EntityType, Span
from cleaner.native import rust

name = "dict"

PATTERN_TIMEOUT = 1.0   # секунд на один пользовательский шаблон
_CACHE = 8              # таблиц написаний в памяти (_compiled)
_Key = tuple[tuple[str, ...], tuple[str, ...], tuple[int, ...]]    # написания, режимы, номера нагрузок


class _NativeTable(Protocol):
    def find(self, text: str) -> list[tuple[int, int, int]]: ...


_Tables = tuple[Forms[int], Digits[tuple[int, ...]]] | _NativeTable
_cache: list[tuple[_Key, _Tables]] = []
_cache_lock = threading.Lock()
_generation = 0
# Нагрузка написания — номер пары (тип, источник): кортежи и таблицы из строк и чисел сборщик мусора не обходит.
_PAYLOADS = [(type_, source) for type_ in EntityType for source in (name, "manual")]
_PAYLOAD = {payload: number for number, payload in enumerate(_PAYLOADS)}
_DIGIT_PAYLOADS = frozenset(_PAYLOAD[type_, name] for type_ in DIGIT_TYPES)     # ищутся и по цифрам (_digits)
_DIGIT_KINDS = {payload: _PAYLOADS[payload][0] for payload in _DIGIT_PAYLOADS}


def clear_cache() -> None:
    global _generation
    with _cache_lock:
        _cache.clear()
        _generation += 1


def _mode(type_: EntityType) -> str:
    return "strict" if type_ in STRICT_TYPES else "letters"


_COLUMNS = {kind: (_mode(kind), _PAYLOAD[kind, name], _PAYLOAD[kind, "manual"]) for kind in EntityType}


def _compiled(forms: _Key, lease=None) -> _Tables:
    """Таблицы написаний — прежние, если написания те же, в том же порядке: сборка на тысячах сущностей чата стоила
    десятки миллисекунд на каждый проход очистки каждой строки. Ключ — сами написания (сравнение, а не хэш)."""
    with _cache_lock:
        generation = _generation
        allowed = lease is None or lease.active
        for i, (key, compiled) in enumerate(_cache) if allowed else ():
            if key == forms:
                _cache.append(_cache.pop(i))
                return compiled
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
    if isinstance(table, tuple):
        written, numbers = table
        found = written.find(text)
    else:
        numbers = None
        found = table.find(text)
    # Номер в другой записи: «9031112233» и «903 111-22-33» при известном «+7 (903) 111-22-33» (FR-3.4).
    if numbers is not None and numbers.keys:
        seen = set(found)
        found.extend((start, end, p) for start, end, payloads in numbers.find(text)
                     for p in payloads if (start, end, p) not in seen)
    spans = [Span(start, end, *_PAYLOADS[payload]) for start, end, payload in found]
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
_CASES = ("gent", "datv", "accs", "ablt", "loct")
_PIECE = regex.compile(r"«[^»]*»|“[^”]*”|„[^“”]*[“”]|\"[^\"]*\"|[^\W\d_]+(?:-[^\W\d_]+)*|.", regex.DOTALL)
_CYRILLIC = regex.compile(r"[а-яё]", regex.IGNORECASE)
_NAME_GRAMMEMES = ("Name", "Surn", "Patr")


def _parse(word: str, person: bool, gender: str | None):
    """Разбор слова в именительном падеже единственного числа; у людей — как части имени, если такой есть; из равных —
    рода фразы."""
    from cleaner.core.entities.names import _morph

    parses = [
        p for p in _morph().parse(word)
        if "nomn" in p.tag and "plur" not in p.tag and p.tag.POS in ("NOUN", "ADJF", "PRTF")
    ]
    if person and any(g in p.tag for p in parses for g in _NAME_GRAMMEMES):
        parses = [p for p in parses if any(g in p.tag for g in _NAME_GRAMMEMES)]
    return next((p for p in parses if p.tag.gender == gender), parses[0] if parses else None)


def _cased(original: str, word: str) -> str:
    return "-".join(part[:1].upper() + part[1:] for part in word.split("-")) if original[:1].isupper() else word


def _form(parsed, original: str, case: str) -> str | None:
    # Остаёмся в парадигме исходного написания, включая превосходную степень и род.
    if parsed.tag.POS == "ADJF" and "Supr" in parsed.tag:
        base = original.lower()
        forms = (f for f in parsed.lexeme if f.tag.case == case and f.tag.gender == parsed.tag.gender
                 and f.tag.number == parsed.tag.number and "Supr" in f.tag)
        form = max(forms, key=lambda candidate: len(commonprefix((base, candidate.word))), default=None)
    else:
        form = parsed.inflect({case})
    return form.word if form is not None else None


@lru_cache(maxsize=16384)
def inflected(type_: EntityType, value: str) -> tuple[str, ...]:
    """Падежные формы значения, кроме него самого; () — тип не склоняется или склонять нечего."""
    if type_ not in INFLECTED_TYPES:
        return ()
    from cleaner.core.entities.names import _morph

    pieces = _PIECE.findall(value)
    words = [
        i for i, piece in enumerate(pieces)
        if _CYRILLIC.search(piece) and piece[0] not in "«“„\""
        and (type_ is EntityType.PERSON or len(piece) == 1 or not piece.isupper())
    ]
    person = type_ is EntityType.PERSON
    analyses = {i: [p for p in _morph().parse(pieces[i]) if "nomn" in p.tag] for i in words}
    tags = [(i, [(p.tag.POS, "plur" in p.tag, "Name" in p.tag or "Patr" in p.tag, "Surn" in p.tag, p.tag.gender)
                 for p in choices]) for i, choices in analyses.items()]

    def cases(i: int, j: int):
        return [_form(analyses[i][j], pieces[i], case) for case in _CASES]

    return tuple(rust.dictionary_forms(pieces, tags, person, cases))


def entry(type_: EntityType, value: str, aliases: tuple[str, ...], inflect: bool) -> DictEntry:
    """Запись словаря для ядра: с отметкой «искать во всех падежах» к вариантам добавляются падежные формы значения и
    каждого варианта."""
    if not inflect:
        return DictEntry(type_, value, aliases)
    forms = [form for written in (value, *aliases) for form in inflected(type_, written)]
    return DictEntry(type_, value, tuple(dict.fromkeys([*aliases, *forms])))
