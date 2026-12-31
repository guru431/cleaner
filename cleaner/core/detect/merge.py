"""Объединение фрагментов разных слоёв."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from cleaner.core.detect.base import DetectContext
from cleaner.core.entities import netmap
from cleaner.core.types import STRICTNESS, EntityType, Span
from cleaner.native import rust


@dataclass(frozen=True)
class MergedSpan:
    start: int
    end: int
    type: EntityType
    sources: tuple[str, ...]
    searchable: bool = True    # Span.searchable
    # Фрагмент слит из нескольких находок, и ни одна не покрывает его целиком («Иван Иван» в «Иван Иван Иван»): искомы
    # их написания, а не он сам (searchable=False) — иначе цепочка становилась написанием длиной в себя (5.7, шаг 2).
    forms: tuple[str, ...] = ()
    # Где во фрагменте лежат правила пользователя, поглотившие имя или адрес e-mail (5.7), и их типы: выданную замену в
    # нём они не трогают, а часть, задетая правилом, получает его тип (5.10). mail — поглощён адрес: части вне правил —
    # части адреса (имя входа — ACCOUNT).
    ruled: tuple[tuple[int, int, EntityType], ...] = ()
    mail: bool = False
    # Адрес e-mail делится и без выданной замены рядом: в нём лежит находка строже его политики (известный домен при
    # DOMAIN «блокировать»), и её часть держит свою политику — она тоже в ruled (5.10).
    parted: bool = False
    # Фрагмент имени стоит через точку после выданной замены или метки и перед ней (5.10): это часть имени, а не имя.
    follows: bool = False
    precedes: bool = False
    # Значение сущности, если оно не текст фрагмента: адрес e-mail с выданной заменой внутри — с её оригиналом (5.10).
    value: str | None = None
    # Фрагмент целиком — находка старшего типа, подтверждённая контрольной суммой или строгим форматом (Span.validated):
    # экран проверки объясняет этим замену (FR-6.1). Части записи и слитые из нескольких находок — нет.
    validated: bool = False


# Шаг 3 (раздел 5.7): части имени рядом — фамилия, имя, отчество, инициалы — один PERSON. Имя — до четырёх слов
# («Ильхам Гейдар оглы Алиев», «Иванов И. И.»); ряд длиннее — список людей через пробел, и части остаются как найдены.
NAME_WORDS = 4


def merge(text: str, spans: Iterable[Span], ctx: DetectContext) -> list[MergedSpan]:
    """Объединить пересечения с учётом правил частей имени и склеить соседние части ФИО."""
    from cleaner.core.entities.resolve import name_parts, name_rules

    ruled = name_rules((value, type_) for value, type_, _ in ctx.manual)
    return rust.merge_findings(
        text, spans, ctx, lambda value: name_parts(value, False, ruled),
        (NAME_WORDS, netmap.MAPPED_DOTTED, STRICTNESS), (EntityType, MergedSpan),
    )
