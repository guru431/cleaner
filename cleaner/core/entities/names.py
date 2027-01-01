"""Разбор и сведение ФИО (раздел 5.9): роли частей и начальные формы — по pymorphy3.

Упоминание совместимо с сущностью, если ни одна его часть ей не противоречит и хотя бы одна совпала;
присоединяется, если совместимая сущность в чате ровно одна. Мужчина и женщина с одной фамилией,
упомянутые только по фамилии, сливаются — ошибка полезности, а не приватности; исправляется вручную.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

from cleaner.core.types import Entity
from cleaner.native import rust

FIXED_RANK = 1_000_000          # значение для восстановления задал пользователь — разбор его больше не меняет


@dataclass(frozen=True)
class Word:
    """Слово упоминания: варианты (роль, начальная форма) по всем разборам — или инициал."""

    options: tuple[tuple[str, str], ...] = ()   # роли: last | first | middle | word (роль не определена)
    initial: str = ""                           # инициал — буква в нижнем регистре
    nominative: bool = True


@lru_cache(maxsize=1)
def _morph():
    import pymorphy3

    return pymorphy3.MorphAnalyzer()


@lru_cache(maxsize=8192)
def _word(token: str) -> Word:
    options, initial, nominative = rust.name_word(token, _morph)
    return Word(tuple(options), initial, nominative)


def parse(mention: str) -> tuple[Word, ...]:
    return rust.name_parse(mention, _word)


def analyses(mention: tuple[Word, ...]):
    return rust.name_analyses(mention)


@lru_cache(maxsize=8192)
def _kind(word: str) -> str:
    """noun — нарицательное существительное из словаря, function — предлог, союз или частица, other — прочее."""
    return rust.noun_kind(word, _morph())


@lru_cache(maxsize=8192)
def part_of_speech(word: str) -> str | None:
    """Часть речи слова по первому, самому вероятному разбору (NOUN, ADJF, PREP…); None — слова нет в словаре."""
    return rust.part_of_speech(word, _morph())


@lru_cache(maxsize=8192)
def animate(word: str) -> bool:
    """Среди разборов слова как существительного есть одушевлённый: «волк», «кузнец», «ворона» бывают фамилиями,
    а «копию», «счёт», «сервер» — нет."""
    return rust.animate_noun(word, _morph())


def common_nouns(value: str) -> bool:
    """Только нарицательные существительные из словаря и служебные слова между ними: «из бухгалтерии», «отдел кадров».

    Прилагательное не в счёт: «чапаевская аллея», «васильевского острова» — часть адреса.
    """
    return rust.common_nouns(value, _kind)


def compatible(mention: tuple[Word, ...], entity: Entity) -> bool:
    return rust.compatible_person(mention, entity, parse)


def entity_keys(entity: Entity) -> set[str]:
    """Ключи сущности для отбора кандидатов в compatible (word_keys): «=часть», «.инициал», «-роль», которой у неё нет, и
    «-.» — нет ни имени, ни отчества. У сущности без частей из старых версий ключ один — пустая строка."""
    return rust.person_keys(list(entity.parts.items()), entity.words)


def word_keys(word: Word) -> set[str]:
    """Ключи сущностей, которым слово упоминания не противоречит (_outcome — match или new): сущность, совместимая с
    упоминанием, есть среди сущностей с ключами каждого его слова."""
    return rust.person_word_keys((word.options, word.initial, word.nominative))


def rank(mention: tuple[Word, ...]) -> int:
    """Полнота написания; именительный падеж важнее полноты (раздел 5.9)."""
    return rust.person_rank(analyses(mention))


def absorb(entity: Entity, mention: tuple[Word, ...], value: str) -> None:
    """Дополнить сущность частями упоминания; самое полное написание в именительном — значение для восстановления."""
    rust.absorb_person(entity, mention, value, parse, FIXED_RANK)
