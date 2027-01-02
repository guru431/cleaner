"""Меры качества (ТЗ, раздел 9, QA-2): полнота по сущностям и по упоминаниям, точность по пересечению, точность
типа, лишне скрытые знаки вне эталона, лишние замены среди версий, кодов ошибок и общеизвестных доменов.

Точность по пересечению засчитывает найденный фрагмент, если он задел любой эталонный, — без учёта типа и лишнего
захвата: одна замена на весь текст дала бы 1,0. Поэтому рядом — точность типа и доля скрытых знаков вне эталона."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from cleaner.core.types import EntityType
from cleaner.native import rust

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
CLASSES = tuple(rust.eval_classes())


entity_classes = rust.eval_entity_classes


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


covered = rust.eval_covered
evaluate = rust.eval_rows
recall_by_class = rust.eval_recall
interval = rust.eval_interval
