"""Прогон эталонного набора по слоям 1–3, 1–4, 1–5 (QA-5), сравнение с базовым замером (QA-6) и паспорт качества.

Базовый замер и паспорт лежат открыто в settings: только счётчики и отпечатки, без текстов. Базовый замер хранится
по набору и по каждому набору слоёв отдельно — сохранение одних слоёв не стирает другие. Сравнивается только замер
того же набора (отпечаток) с теми же знаменателями классов; иначе слои «не проверены», а не «ухудшений нет».
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from cleaner import models
from cleaner.core.pipeline import Layers, sanitize
from cleaner.core.types import Settings
from cleaner.eval import controls as controls
from cleaner.eval.metrics import Example, Predict, Report
from cleaner.native import rust

LAYER_SETS = rust.LAYER_SETS
BASELINE_KEY = "eval.baseline"
PASSPORT_KEY = "eval.passport"
GOLD = "gold"                       # собственный набор; открытые — «open:<имя набора из манифеста>»
PARTITIONS = {"tuning": "Для настройки", "control": "Контрольный"}
OPEN_PREFIX = "open:"
UNIT_GOLD = "сущности разметки экрана проверки (QA-2: защищена, только если скрыты все её упоминания)"
UNIT_OPEN = (
    "сущности после преобразования открытого набора: одно значение одного типа в примере — одна сущность, "
    "разные формы имени — разные"
)
UNIT_FILE = "номера сущностей из файла: единица зависит от разметки снимка"
_CODE = ("core", "data", "eval")     # каталоги пакета, от которых зависит замер


example_from = rust.eval_example
valid_annotation = rust.valid_annotation
gold_examples = rust.gold_examples
jsonl_examples = rust.jsonl_examples
layers_for = rust.eval_layers


def predictor(settings: Settings, layers: Layers, *, strict=False) -> Predict:
    """Каждый пример — в новом чате, с общими настройками (словарь организации, политики)."""
    return partial(rust.eval_predict, settings, layers, strict, sanitize)


run = rust.eval_run
share = rust.eval_share
confidence = rust.eval_confidence


def format_results(results: dict[str, Report], count: int, *, dataset: str = GOLD, transitions: Sequence[dict] = ()) -> str:
    return rust.eval_format(results, count, not dataset.startswith(OPEN_PREFIX), transitions)


# --- отпечатки: набор, настройки, код, модели -------------------------------------------------

def fingerprint(examples: Sequence[Example], key: bytes) -> str:
    """Отпечаток набора: тексты и разметка, порядок примеров не важен."""
    return rust.eval_fingerprints(examples, key, False)[0]


composition = rust.eval_composition
composition_changes = rust.composition_changes
file_label = rust.eval_file_label
settings_fingerprint = rust.eval_settings


def code_fingerprint() -> str:
    """Версия ядра: в установке на сервере нет git (доставка — git archive), поэтому — sha256 исходников ядра,
    встроенных списков и мер. Переводы строк приводятся к LF: на Windows и Linux отпечаток тот же."""
    root = Path(__file__).resolve().parents[1]
    return rust.source_fingerprint(root, _CODE, rust.SOURCE_ID)[0]


def model_revisions(models_dir: Path | None) -> dict[str, str]:
    """Ревизии моделей слоя 4 из манифестов models download; «нет» — модель не загружена или манифест повреждён."""
    return rust.eval_revisions(models_dir, (models.RUBERT_DIR, models.GLINER_DIR), models.MANIFEST)


summary = rust.eval_summary


# --- базовый замер (QA-6) ----------------------------------------------------------------

@dataclass
class Comparison:
    updates: dict = field(default_factory=dict)
    changes: dict = field(default_factory=dict)
    drops: list[str] = field(default_factory=list)       # полнота класса упала
    unchecked: list[str] = field(default_factory=list)   # сопоставимого базового замера нет — QA-6 не проверена
    replace: list[str] = field(default_factory=list)     # слои, чей базовый замер снят на другом наборе: замена — только явно
    warnings: list[str] = field(default_factory=list)    # цена маскирования; предупреждение отдельно от запрета QA-6

    def verdict(self) -> str:
        return rust.eval_verdict(self)

    def lines(self) -> list[str]:
        return rust.eval_lines(self)


def baselines(repo) -> dict[str, dict[str, dict]]:
    """Набор -> слои -> {fingerprint, examples, classes: {класс: [скрыто, всего]}}."""
    return rust.eval_baselines(repo, BASELINE_KEY)


save_baseline = rust.eval_save
target_failures = rust.eval_targets


def compare(results: dict[str, Report], baseline: dict[str, dict], fp: str, examples: int) -> Comparison:
    """QA-6: изменение не принимается, если полнота любого класса упала против базового замера того же набора.
    Нет замера слоёв, замер на другом наборе или с другими знаменателями класса — «не проверено»."""
    return rust.eval_compare(results, baseline, fp, examples, Comparison)


# --- замер и паспорт качества ---------------------------------------------------------------

@dataclass
class Measurement:
    results: dict[str, Report]
    comparison: Comparison
    fingerprint: str
    examples: int
    transitions: list[dict] = field(default_factory=list)
    controls: dict = field(default_factory=dict)


json_report = rust.eval_json


def passport(repo) -> dict[str, dict]:
    """Последний замер каждого набора: набор -> запись measure."""
    return rust.eval_passport(repo, PASSPORT_KEY)


def measure(
    repo, dataset: str, examples: Sequence[Example], layer_sets: Sequence[str], engines: Any, models_dir: Path | None,
    unit: str = UNIT_GOLD, source: dict | None = None, *, snapshot=None, pending=None,
) -> Measurement:
    """Замер, сравнение с базовым и запись в паспорт как последнего замера этого набора."""
    return rust.eval_measure(repo, dataset, examples, layer_sets, engines, models_dir, unit,
                             source or {}, snapshot, pending)
