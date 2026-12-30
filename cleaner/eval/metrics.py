"""Меры качества (ТЗ, раздел 9, QA-2): полнота по сущностям и по упоминаниям, точность по пересечению, точность
типа, лишне скрытые знаки вне эталона, лишние замены среди версий, кодов ошибок и общеизвестных доменов.

Точность по пересечению засчитывает найденный фрагмент, если он задел любой эталонный, — без учёта типа и лишнего
захвата: одна замена на весь текст дала бы 1,0. Поэтому рядом — точность типа и доля скрытых знаков вне эталона."""
from __future__ import annotations

import re
import math
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

from cleaner.core.detect.base import DetectContext
from cleaner.core.detect.infra import well_known
from cleaner.core.types import EntityType, Settings
from cleaner.native import rust

T = EntityType


@dataclass(frozen=True)
class GoldSpan:
    start: int
    end: int
    type: EntityType
    entity: int            # номер сущности в примере: защищена, только если скрыты все её упоминания
    origin: str = ""       # dictionary — значение из словаря организации (класс QA-3 «Словарь организации»)
    secret_context: str = ""  # format_key | free; legacy annotations are explicitly unclassified


@dataclass(frozen=True)
class Example:
    text: str
    spans: tuple[GoldSpan, ...]
    scenario: str = ""
    source: str = ""
    strict_config: bool | None = None


Predicted = tuple[int, int, EntityType]
Predict = Callable[[str], list[Predicted]]

# Классы QA-3: название, отбор сущности (тип, происхождение), целевая полнота; None — цель не задана, значение измеряется.
CLASSES: tuple[tuple[str, Callable[[EntityType, str, str], bool], float | None], ...] = (
    ("Жёсткий формат и контрольная сумма", lambda t, o, c: t in {T.EMAIL, T.IP, T.MAC, T.INN, T.SNILS, T.OGRN, T.CARD}, 0.99),
    ("Секреты: формат или ключ", lambda t, o, c: t is T.SECRET and c == "format_key", 0.99),
    ("Секреты: свободный контекст", lambda t, o, c: t is T.SECRET and c == "free", None),
    ("Секреты: не классифицированы", lambda t, o, c: t is T.SECRET and c not in ("format_key", "free"), None),
    ("Словарь организации", lambda t, o, c: o == "dictionary", 1.00),
    ("ФИО", lambda t, o, c: t is T.PERSON, 0.90),
    ("Организации и почтовые адреса", lambda t, o, c: t in {T.ORG, T.ADDRESS}, 0.80),
    ("Хосты и учётные записи", lambda t, o, c: t in {T.HOST, T.ACCOUNT} and o != "dictionary", None),
    ("TERM", lambda t, o, c: t is T.TERM and o != "dictionary", None),
    *((type_.value, lambda t, o, c, expected=type_: t is expected, None) for type_ in
      (T.PHONE, T.PASSPORT, T.BANK_ACCOUNT, T.KPP, T.OMS, T.BIRTHDATE, T.DOMAIN, T.SID, T.DN)),
)
_HOST_CLASS = "Хосты и учётные записи"
_EXCLUDE_DICTIONARY = frozenset({_HOST_CLASS, "TERM"})


@lru_cache(maxsize=1)
def class_table():
    """Compile the QA-3 predicates once for both metrics and coverage."""
    classes = {}
    for kind in EntityType:
        for origin in ("", "dictionary"):
            for context in ("", "free", "format_key"):
                classes[kind.value, bool(origin), context] = [
                    i for i, (_, belongs, _) in enumerate(CLASSES) if belongs(kind, origin, context)
                ]
    titles = [title for title, _, _ in CLASSES]
    return titles, classes, {i for i, title in enumerate(titles) if title in _EXCLUDE_DICTIONARY}


def entity_classes(mentions: Iterable[tuple[EntityType, str, str]]) -> tuple[str, ...]:
    evidence = tuple(mentions)
    from_dictionary = any(origin == "dictionary" for _, origin, _ in evidence)
    return tuple(
        title for title, belongs, _ in CLASSES
        if (title not in _EXCLUDE_DICTIONARY or not from_dictionary) and any(belongs(*mention) for mention in evidence)
    )


_VERSION = re.compile(r"(?<![\w.])v?\d+\.\d+(?:\.\d+)?(?![\w.])")          # 2.4, 10.0.19045 — но не IPv4
_ERROR = re.compile(
    r"(?<![\w-])(?:0[xX][0-9A-Fa-f]{4,8}|[A-Z]{2,10}-\d{3,6}|(?i:HTTP|код|code|error|ошибка)\s+\d{3,5})(?![\w-])",
)
_DOTTED = re.compile(r"(?<![\w.-])[\w-]+(?:\.[\w-]+)+(?![\w-])")


@dataclass
class Report:
    entities: Counter = field(default_factory=Counter)           # тип -> сущностей в эталоне
    protected: Counter = field(default_factory=Counter)          # тип -> скрытых целиком
    mentions: Counter = field(default_factory=Counter)           # тип -> упоминаний в эталоне
    mentions_hidden: Counter = field(default_factory=Counter)    # тип -> упоминаний, закрытых целиком
    classes: dict[str, list[int]] = field(default_factory=dict)  # класс QA-3 -> [скрыто, всего]
    scenarios: dict[str, dict[str, list[int]]] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    outcomes: dict[str, dict[str, str]] = field(default_factory=dict)
    found: Counter = field(default_factory=Counter)              # тип найденного -> фрагментов
    correct: Counter = field(default_factory=Counter)            # тип найденного -> задевших эталон
    typed: Counter = field(default_factory=Counter)              # тип найденного -> задевших эталон того же типа
    chars_masked: int = 0         # знаков, закрытых найденным
    chars_outside: int = 0        # из них вне всех эталонных фрагментов
    chars_free: int = 0           # знаков текста вне всех эталонных фрагментов
    candidates: int = 0           # версий, кодов ошибок и общеизвестных доменов вне эталонной разметки
    overmasked: int = 0           # из них заменено


def covered(start: int, end: int, ranges: Sequence[tuple[int, int]]) -> bool:
    """Фрагмент [start, end) целиком закрыт объединением найденных."""
    position = start
    for s, e in sorted(ranges):
        if s > position:
            break
        position = max(position, e)
        if position >= end:
            return True
    return position >= end


def _overlaps(start: int, end: int, ranges: Sequence[tuple[int, int]]) -> bool:
    return any(s < end and start < e for s, e in ranges)


def _union(ranges: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[list[int]] = []
    for s, e in sorted(ranges):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        elif s < e:
            merged.append([s, e])
    return [(s, e) for s, e in merged]


def _common(a: Sequence[tuple[int, int]], b: Sequence[tuple[int, int]]) -> int:
    """Знаков в пересечении двух объединений (отрезки упорядочены и не пересекаются)."""
    total = i = j = 0
    while i < len(a) and j < len(b):
        total += max(0, min(a[i][1], b[j][1]) - max(a[i][0], b[j][0]))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return total


def _candidates(text: str) -> list[tuple[int, int]]:
    """Версии, коды ошибок и общеизвестные имена — по тому же правилу, что слой 3 (infra.well_known): ресурс арендатора
    под общеизвестным доменом («romashka-sql.database.windows.net») кандидатом лишней замены не считается."""
    ctx = DetectContext(Settings())
    found = [m.span() for m in _VERSION.finditer(text)] + [m.span() for m in _ERROR.finditer(text)]
    found += [m.span() for m in _DOTTED.finditer(text) if well_known(m.group(), ctx)]
    return found


def evaluate(
    examples: Sequence[Example], predict: Predict, observe: Callable[[tuple[str, ...], bool], None] | None = None,
    *, strict_predict: Predict | None = None, identifiers=(),
) -> Report:
    report = Report()
    if rust is not None:
        def rows():
            for index, example in enumerate(examples):
                fn = strict_predict if example.strict_config and strict_predict else predict
                gold = [(s.start, s.end, s.type, str(s.entity),
                         s.origin if s.origin == "dictionary" else "",
                         s.secret_context if s.secret_context in ("free", "format_key") else "")
                        for s in example.spans]
                yield (len(example.text), fn(example.text), gold, _candidates(example.text), example.source or "",
                       example.scenario, identifiers[index] if identifiers and gold else None)

        rust.evaluate(rows(), class_table(), report, EntityType, observe)
        return report
    for index, example in enumerate(examples):
        if example.source:
            report.sources.add(example.source)
        predicted = (strict_predict if example.strict_config and strict_predict else predict)(example.text)
        ranges = [(start, end) for start, end, _ in predicted]
        gold = [(span.start, span.end) for span in example.spans]
        closed_spans = [covered(s.start, s.end, ranges) for s in example.spans]
        by_entity: dict[int, list[GoldSpan]] = {}
        covered_mentions: dict[int, list[bool]] = {}
        for span, closed in zip(example.spans, closed_spans, strict=True):
            by_entity.setdefault(span.entity, []).append(span)
            covered_mentions.setdefault(span.entity, []).append(closed)
        for mentions in by_entity.values():
            first = mentions[0]
            closed = covered_mentions[first.entity]
            hidden = all(closed)
            report.entities[first.type] += 1
            report.protected[first.type] += hidden
            report.mentions[first.type] += len(mentions)
            report.mentions_hidden[first.type] += sum(closed)
            classes = entity_classes((m.type, m.origin, m.secret_context) for m in mentions)
            for title in classes:
                if identifiers:
                    outcomes = report.outcomes.setdefault(title, {})
                    key = identifiers[index]
                    outcomes[key] = outcomes.get(key, "") + ("1" if hidden else "0")
                counts = report.classes.setdefault(title, [0, 0])
                counts[0] += hidden
                counts[1] += 1
                counts = report.scenarios.setdefault(example.scenario, {}).setdefault(title, [0, 0])
                counts[0] += hidden
                counts[1] += 1
            if observe is not None:
                observe(classes, hidden)
        for start, end, type_ in predicted:
            report.found[type_] += 1
            report.correct[type_] += _overlaps(start, end, gold)
            report.typed[type_] += _overlaps(start, end, [(s.start, s.end) for s in example.spans if s.type is type_])
        masked, marked = _union(ranges), _union(gold)
        length = sum(e - s for s, e in masked)
        report.chars_masked += length
        report.chars_outside += length - _common(masked, marked)
        report.chars_free += len(example.text) - sum(e - s for s, e in marked)
        for start, end in _candidates(example.text):
            if not _overlaps(start, end, gold):
                report.candidates += 1
                report.overmasked += _overlaps(start, end, ranges)
    return report


def recall_by_class(report: Report) -> dict[str, float]:
    return {title: hidden / total for title, (hidden, total) in report.classes.items() if total}


def interval(hidden: int, total: int) -> tuple[float, float] | None:
    """Descriptive 95% Wilson interval; entity dependence limits generalization."""
    if not total:
        return None
    z = 1.959963984540054
    p, denom = hidden / total, 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    width = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return max(0.0, center - width), min(1.0, center + width)
