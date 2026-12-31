"""Объединение фрагментов разных слоёв."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

from cleaner.core.detect.base import DetectContext
from cleaner.core.entities import hostmap, netmap
from cleaner.core.types import STRICTNESS, EntityType, Policy, Span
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
_NAME_SPACE = r"[ \u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]"
_NAME_GAP = re.compile(rf"{_NAME_SPACE}+")
_INITIAL_GAP = re.compile(rf"\.{_NAME_SPACE}*")
_LONE_LETTER = re.compile(r"(?<![^\W\d_])[^\W\d_]$")
_INITIALS = rf"[А-ЯЁA-Z]\.(?:{_NAME_SPACE}?[А-ЯЁA-Z]\.)?"
_INITIALS_AFTER = re.compile(rf"{_NAME_SPACE}+({_INITIALS})")
_INITIALS_BEFORE = re.compile(rf"(?<![^\W\d_])({_INITIALS}){_NAME_SPACE}*$")


def _joined(text: str, pieces: list[MergedSpan]) -> MergedSpan:
    """Имя из соседних частей. Часть, искомая не целиком (слияние пересекающихся находок), делает таким и имя: оно
    хранит написания частей."""
    sources = tuple(dict.fromkeys(source for piece in pieces for source in piece.sources))
    start, end = pieces[0].start, pieces[-1].end
    if all(piece.searchable for piece in pieces):
        return MergedSpan(start, end, EntityType.PERSON, sources)
    forms = tuple(dict.fromkeys(
        form for piece in pieces for form in ((text[piece.start:piece.end],) if piece.searchable else piece.forms)
    ))
    return MergedSpan(start, end, EntityType.PERSON, sources, searchable=False, forms=forms)


def _join_names(text: str, spans: list[MergedSpan]) -> list[MergedSpan]:
    if not any(s.type is EntityType.PERSON for s in spans):
        return spans
    parts, groups = rust.join_names(text, [(s.start, s.end, s.type is EntityType.PERSON) for s in spans], NAME_WORDS)
    adjusted = [s if (a, b) == (s.start, s.end) else replace(s, start=a, end=b)
                for s, (a, b, _) in zip(spans, parts, strict=True)]
    return [adjusted[i] if j == i + 1 else _joined(text, adjusted[i:j]) for i, j, _, _ in groups]


_DOTTED_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)+")
_NAME_PART = re.compile(r"[^.\\]+")         # часть имени через «.», «\.» или «\\.» (регулярное выражение)
_NAME_TYPES = (EntityType.HOST, EntityType.DOMAIN)


def _name_kept(
    text: str, group: list[Span], start: int, end: int, policies: Mapping[EntityType, Policy], ctx: DetectContext,
) -> EntityType | None:
    """Тип имени узла, домена или адреса e-mail, если правила пользователя в нём легли на целые части имени (раздел 6.4:
    каждая часть слева и домен; у адреса — имени после «@»). Такое правило имя не поглощает: часть получит его тип при
    подмене (resolve._name), адрес — свою метку, в которой скрыта и часть. Правило типа со строже политикой, чем у
    адреса, адрес поглощает: метка адреса не блокировала бы выдачу и восстанавливалась бы целиком (у имени узла политику
    части держит resolve._name). Части — как у подмены (resolve.name_parts): суффикс арендатора («database.windows.net»)
    подмены не получает, и правило на нём или его части имя поглощает, иначе значение правила осталось бы открытым.
    Правило типа HOST или DOMAIN на суффиксе арендатора делит имя как обычное (resolve.name_parts)."""
    from cleaner.core.entities.resolve import name_parts, name_rules     # resolve импортирует этот модуль
    name = next((
        s for s in group
        if s.source != "manual" and s.type in (*_NAME_TYPES, EntityType.EMAIL) and (s.start, s.end) == (start, end)
    ), None)
    if name is not None and name.type is EntityType.EMAIL:
        own = STRICTNESS.get(policies.get(EntityType.EMAIL), 0)
        if any(STRICTNESS.get(policies.get(s.type), 0) > own for s in group if s.source == "manual"):
            return None
        at = text.rfind("@", start, end)
        if at >= 0:
            start = at + 1
        else:
            at = text.rfind("%40", start, end)
            if at < 0:
                return None
            start = at + 3
    dotted = hostmap.dotted(text[start:end])        # имя через «\.» и «\\.» — как через точку
    if name is None or not _DOTTED_NAME.fullmatch(dotted):
        return None
    left, registrable = name_parts(dotted, False, name_rules((value, type_) for value, type_, _ in ctx.manual))
    labels =[m.span() for m in _NAME_PART.finditer(text, start, end)]
    edges = {*labels[:len(left)], *([(labels[len(left)][0], end)] if registrable else [])}
    return name.type if all((s.start, s.end) in edges for s in group if s.source == "manual") else None


def _opened(value: str, type_: EntityType, ctx: DetectContext) -> bool:
    """Значение открыто списком «никогда не скрывать» или правилом «открыть»; имя через «\\.» — то же значение."""
    value = value.lower()
    if type_ in _NAME_TYPES:
        value = hostmap.dotted(value)
    return value in ctx.settings.never or value in ctx.unmask


def _native_merge(text: str, spans: Iterable[Span], ctx: DetectContext) -> list[MergedSpan]:
    policies = ctx.settings.policies
    active = [s for s in spans if s.end > s.start and policies.get(s.type) is not Policy.OFF]
    addresses = None

    def opened(start: int, end: int, index: int, whole: bool) -> bool:
        nonlocal addresses
        if not ctx.settings.never and not ctx.unmask:
            return False
        kind = active[index].type
        value = text[start:end]
        if whole and kind is EntityType.IP:
            if addresses is None:
                addresses = netmap.addresses(ctx.settings.never | ctx.unmask)
            if netmap.canonical_forms(value.lower()) & addresses:
                return True
        return _opened(value, kind, ctx)

    def keep(indices, start, end):
        return _name_kept(text, [active[i] for i in indices], start, end, policies, ctx)

    rows = [(s.start, s.end, s.type, s.source, s.validated, s.searchable, STRICTNESS.get(policies.get(s.type), 0))
            for s in active]
    result = []
    for a, b, index, sources, searchable, forms, ruled, mail, parted, validated in rust.merge_spans(rows, opened, keep):
        result.append(MergedSpan(
            a, b, active[index].type, tuple(active[i].source for i in sources), searchable,
            tuple(dict.fromkeys(text[active[i].start:active[i].end] for i in forms)),
            tuple((active[i].start, active[i].end, active[i].type) for i in ruled),
            mail, parted=parted, validated=validated,
        ))
    return _join_names(text, result)


def merge(text: str, spans: Iterable[Span], ctx: DetectContext) -> list[MergedSpan]:
    return _native_merge(text, spans, ctx)
