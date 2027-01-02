"""Разбор и сведение ФИО (раздел 5.9): роли частей и начальные формы — по pymorphy3.

Упоминание совместимо с сущностью, если ни одна его часть ей не противоречит и хотя бы одна совпала;
присоединяется, если совместимая сущность в чате ровно одна. Мужчина и женщина с одной фамилией,
упомянутые только по фамилии, сливаются — ошибка полезности, а не приватности; исправляется вручную.
"""
from __future__ import annotations

from functools import lru_cache

from cleaner.core.types import Entity
from cleaner.native import rust

FIXED_RANK = 1_000_000          # значение для восстановления задал пользователь — разбор его больше не меняет


Word = rust.Word


@lru_cache(maxsize=1)
def _morph():
    import pymorphy3

    return pymorphy3.MorphAnalyzer()


@lru_cache(maxsize=8192)
def _word(token: str) -> Word:
    return rust.name_word(token, _morph)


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


entity_keys = rust.person_keys
word_keys = rust.person_word_keys
rank = rust.mention_rank


def absorb(entity: Entity, mention: tuple[Word, ...], value: str) -> None:
    """Дополнить сущность частями упоминания; самое полное написание в именительном — значение для восстановления."""
    rust.absorb_person(entity, mention, value, parse, FIXED_RANK)
