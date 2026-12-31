"""Поиск известных написаний в тексте."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Generic, TypeVar

from cleaner.core.types import EntityType
from cleaner.native import rust

T = TypeVar("T")


def normalize(text: str) -> str:
    """Та же нормализация, что при поиске, — для ключей сопоставления написаний."""
    return rust.normalize(text)


class Forms(Generic[T]):
    """Таблица написаний для find_forms, собранная один раз: её можно искать во многих текстах. После сборки не
    меняется — общая для потоков."""

    __slots__ = ("_native", "_forms")

    def __init__(self, forms: Iterable[tuple[str, str, T]]):
        self._forms = tuple(forms)
        self._native = rust.Forms([(form, mode) for form, mode, _ in self._forms])

    def extended(self, forms: Iterable[tuple[str, str, T]]) -> Forms[T]:
        """Новая таблица с дополнительными написаниями. Исходная остаётся доступна другим потокам."""
        return Forms((*self._forms, *forms))

    def find(self, text: str) -> list[tuple[int, int, T]]:
        """То же, что find_forms(text, forms)."""
        return [(start, end, self._forms[i][2]) for start, end, i in self._native.find(text)]


DIGIT_TYPES = frozenset({
    EntityType.INN, EntityType.SNILS, EntityType.OGRN, EntityType.KPP, EntityType.OMS, EntityType.CARD,
    EntityType.PASSPORT, EntityType.BANK_ACCOUNT, EntityType.PHONE,
})


def find_forms(text: str, forms: Iterable[tuple[str, str, T]]) -> list[tuple[int, int, T]]:
    """Все вхождения написаний без учёта регистра, «ё/е», вида пробелов и формы записи букв; «\\.» и «\\\\.» — точка,
    «\\@» и «%40» — «@», «%2B» — «+».

    forms — тройки (написание, режим границ, полезная нагрузка). Режимы:
    strict — рядом нет букв, цифр, «_» и «-»; letters — рядом нет букв; none — где угодно.
    Позиции возвращаются в исходном тексте.
    """
    return Forms(forms).find(text)
