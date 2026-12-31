"""Прогон эталонного набора по слоям 1–3, 1–4, 1–5 (QA-5), сравнение с базовым замером (QA-6) и паспорт качества.

Базовый замер и паспорт лежат открыто в settings: только счётчики и отпечатки, без текстов. Базовый замер хранится
по набору и по каждому набору слоёв отдельно — сохранение одних слоёв не стирает другие. Сравнивается только замер
того же набора (отпечаток) с теми же знаменателями классов; иначе слои «не проверены», а не «ухудшений нет».
"""
from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cleaner import models
from cleaner.core.entities import hostmap
from cleaner.core.pipeline import Layers, sanitize
from cleaner.core.types import ChatState, Settings
from cleaner.eval import controls
from cleaner.eval.datasets import snapshot_metadata
from cleaner.eval.metrics import CLASSES, Example, Predict, Report
from cleaner.native import rust
from cleaner.storage.db import transaction

LAYER_SETS = ("1-3", "1-4", "1-5")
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


def example_from(text: str, spans: Sequence[dict], metadata: dict | None = None) -> Example:
    return rust.eval_example(text, spans, metadata or {})


def valid_annotation(row) -> bool:
    return rust.valid_annotation(row)


def gold_examples(repo, purpose: str = "", *, rows=None) -> list[Example]:
    return rust.gold_examples(repo.gold() if rows is None else rows, purpose)


def jsonl_examples(path: Path, *, data: bytes | None = None) -> list[Example]:
    return rust.jsonl_examples(path.read_bytes() if data is None else data)


def layers_for(name: str, engines: Any) -> Layers:
    if name == "1-3":
        return Layers()
    if name == "1-4":
        return Layers(ner=engines.ner())
    return Layers(ner=engines.ner(), llm=engines.llm())


def predictor(settings: Settings, layers: Layers, *, strict=False) -> Predict:
    """Каждый пример — в новом чате, с общими настройками (словарь организации, политики)."""
    def predict(text: str):
        state = ChatState(chat_id="eval", net_key=bytes(32))
        result = sanitize(state, text, settings, layers, strict_config=strict)
        return [(s.start, s.end, state.entities[s.entity_id].type) for s in result.spans]

    return predict


def run(
    examples: Sequence[Example], settings: Settings, layer_sets: Sequence[str], engines: Any,
    *, transitions: list[dict] | None = None, versions: dict | None = None, negative_controls: dict | None = None,
    identifiers=(), prepared_layers=None, predictions=None,
) -> dict[str, Report]:
    selected = [name for name in LAYER_SETS if name in layer_sets]
    with hostmap.using_suffixes(settings.internal_suffixes):
        return rust.eval_run(examples, settings, selected, engines, transitions, versions, negative_controls,
                             identifiers, prepared_layers, predictions)


def share(part: int, whole: int) -> str:
    """Доля с числителем и знаменателем — для отчёта и страницы замера."""
    return f"{part / whole:.3f} ({part}/{whole})" if whole else "—"


def confidence(part: int, whole: int) -> str:
    return rust.eval_confidence(part, whole)


def _targets():
    return [(title, target) for title, _, target in CLASSES]


def format_results(results: dict[str, Report], count: int, *, dataset: str = GOLD, transitions: Sequence[dict] = ()) -> str:
    return rust.eval_format(results, count, not dataset.startswith(OPEN_PREFIX), _targets(), transitions)


# --- отпечатки: набор, настройки, код, модели -------------------------------------------------

def _keyed(key: bytes, data: bytes) -> str:
    """HMAC под ключом, выведенным из общего ключа базы: открытый sha256 короткого примера или значения словаря
    подбирается перебором, а отпечаток лежит открыто в settings."""
    return rust.eval_keyed(key, data)


def fingerprint(examples: Sequence[Example], key: bytes) -> str:
    """Отпечаток набора: тексты и разметка, порядок примеров не важен."""
    return rust.eval_fingerprints(examples, key, False)[0]


def composition(rows, key: bytes, purpose: str) -> dict:
    return rust.eval_composition(rows, key, purpose)


def composition_changes(previous, current) -> list:
    return rust.composition_changes(previous, current)


def file_label(path: Path, key: bytes) -> str:
    """Стабильный идентификатор пользовательского набора без сохранения пути в настройках."""
    return "file-" + _keyed(key, str(path.resolve()).encode("utf-8"))[:24]


def settings_fingerprint(settings: Settings, key: bytes) -> str:
    """Словарь, шаблоны, политики и дополнения внутренних суффиксов — отпечатком, без значений."""
    return rust.eval_settings(settings, key)


def code_fingerprint() -> str:
    """Версия ядра: в установке на сервере нет git (доставка — git archive), поэтому — sha256 исходников ядра,
    встроенных списков и мер. Переводы строк приводятся к LF: на Windows и Linux отпечаток тот же."""
    root = Path(__file__).resolve().parents[1]
    return rust.source_fingerprint(root, _CODE, rust.SOURCE_ID)[0]


def model_revisions(models_dir: Path | None) -> dict[str, str]:
    """Ревизии моделей слоя 4 из манифестов models download; «нет» — модель не загружена или манифест повреждён."""
    if models_dir is None:
        return {}
    found = {}
    for directory in (models.RUBERT_DIR, models.GLINER_DIR):
        try:
            found[directory] = str(json.loads((models_dir / directory / models.MANIFEST).read_text(encoding="utf-8"))["revision"])
        except (OSError, ValueError, KeyError, TypeError):
            found[directory] = "нет"
    return found


def summary(report: Report) -> dict:
    """Счётчики замера для паспорта — без текстов."""
    return rust.eval_summary(report)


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
        if self.drops:
            return "QA-6: полнота упала — изменение не принимается."
        if self.unchecked:
            return "QA-6 не проверена: сопоставимого базового замера нет — это не «ухудшений нет»."
        return "QA-6: ни один класс не упал против базового замера."

    def lines(self) -> list[str]:
        return (
            [f"ПОЛНОТА УПАЛА: {d}" for d in self.drops] + [f"НЕ ПРОВЕРЕНО: {u}" for u in self.unchecked]
            + [f"{layer} · {title} · исправлено {row['gained']}, новых пропусков {row['lost']}"
               for layer, changes in self.changes.items() for title, row in changes.items()]
            + [f"ПОЛЕЗНОСТЬ: {w}" for w in self.warnings] + [self.verdict()]
        )


def baselines(repo) -> dict[str, dict[str, dict]]:
    """Набор -> слои -> {fingerprint, examples, classes: {класс: [скрыто, всего]}}."""
    raw = repo.setting(BASELINE_KEY)
    data = json.loads(raw) if raw else {}
    if data and data.get("version") != 2:
        # Прежний формат — только полноты собственного набора по слоям: без отпечатка и знаменателей сравнивать не с чем.
        return {GOLD: {name: {} for name in data}}
    return data.get("datasets", {})


def save_baseline(repo, dataset: str, results: dict[str, Report], fp: str, examples: int,
                  *, replace: bool = False) -> Comparison:
    """Сохраняет результаты измеренных слоёв и сохраняет совместимые результаты остальных."""
    with repo.lock, transaction(repo.conn):
        stored = baselines(repo)
        previous = stored.get(dataset, {})
        comparison = compare(results, previous, fp, examples)
        layers = rust.eval_update_baseline(previous, results, comparison, fp, examples, replace)
        if layers is not None:
            stored[dataset] = layers
            repo.set_setting(BASELINE_KEY, json.dumps({"version": 2, "datasets": stored}, ensure_ascii=False))
    return comparison


def target_failures(results: dict[str, Report]) -> list[str]:
    return rust.eval_targets(results, _targets())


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


def json_report(
    done: Measurement | None, comparison: Comparison, failures: list[str], *, targets: bool, saved: bool,
) -> dict:
    """Машиночитаемый результат без имён наборов, источников и конфигурации."""
    return rust.eval_json(done, comparison, failures, targets, saved)


def passport(repo) -> dict[str, dict]:
    """Последний замер каждого набора: набор -> запись measure."""
    raw = repo.setting(PASSPORT_KEY)
    stored = json.loads(raw) if raw else {}
    for entry in stored.values():
        entry["source"] = snapshot_metadata(entry.get("source") or {})
    return stored


def measure(
    repo, dataset: str, examples: Sequence[Example], layer_sets: Sequence[str], engines: Any, models_dir: Path | None,
    unit: str = UNIT_GOLD, source: dict | None = None, *, snapshot=None, pending=None,
) -> Measurement:
    """Замер, сравнение с базовым и запись в паспорт как последнего замера этого набора."""
    settings = snapshot["settings"] if snapshot else repo.settings(apply_suffixes=False)
    transitions: list[dict] = []
    fp, identifiers = rust.eval_fingerprints(examples, repo.global_key, True)
    versions = {
        "code": code_fingerprint(), "settings": settings_fingerprint(settings, repo.global_key),
        "models": model_revisions(models_dir) if any(name != "1-3" for name in layer_sets) else {},
    }
    negative_controls = {} if dataset == GOLD else None
    results = run(examples, settings, layer_sets, engines, transitions=transitions, versions=versions,
                  negative_controls=negative_controls, prepared_layers=snapshot["layers"] if snapshot else None,
                  predictions=snapshot.get("predictions") if snapshot else None,
                  identifiers=identifiers)
    measured_at = snapshot["time"] if snapshot else repo.clock.now().isoformat(timespec="seconds")
    entry = rust.eval_measurement(
        examples, results, fp, versions, transitions, negative_controls, unit, snapshot_metadata(source or {}),
        measured_at, snapshot["id"] if snapshot else "", controls,
    )
    if snapshot and "rows" in snapshot:
        purpose = dataset.partition(":")[2]
        current = composition(snapshot["rows"], repo.global_key, purpose)
        previous = snapshot["passport"].get(dataset, {}).get("composition")
        entry["composition"] = current
        entry["composition_changes"] = composition_changes(previous, current) if previous is not None else []

    def record(baseline, stored):
        return rust.eval_record(dataset, results, entry, baseline, stored, Comparison)

    if snapshot:
        comparison = record(snapshot["baseline"], pending)
    else:
        with repo.lock, transaction(repo.conn):
            stored = passport(repo)
            comparison = record(baselines(repo), stored)
            repo.set_setting(PASSPORT_KEY, json.dumps(stored, ensure_ascii=False))
    return Measurement(results, comparison, fp, len(examples), transitions, entry["controls"])
