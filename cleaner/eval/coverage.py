"""Покрытие собственного эталона: только счётчики и явные отметки проверившего."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from cleaner.core.types import EntityType
from cleaner.eval.metrics import CLASSES, class_table, entity_classes
from cleaner.native import rust

SCENARIOS = (
    ("log", "Журнал"), ("config", "Конфигурация"), ("correspondence", "Переписка"),
    ("document", "Документ"), ("agent", "Диалог агента"),
)
CHECKS = (
    ("word_forms", "Формы слов проверены"), ("repeated", "Все повторные упоминания проверены"),
    ("false_positives", "Ложные срабатывания проверены"), ("extraction", "Полнота извлечения проверена"),
)


def metadata(scenario: str = "", checks: Sequence[str] = (), purpose: str = "", source: str = "") -> dict:
    if scenario and scenario not in dict(SCENARIOS):
        raise ValueError("Неизвестный сценарий эталона")
    if set(checks) - dict(CHECKS).keys():
        raise ValueError("Неизвестная отметка проверки эталона")
    if purpose not in ("", "tuning", "control"):
        raise ValueError("Неизвестное назначение эталона")
    result = {"scenario": scenario, "checks": sorted(set(checks))}
    if purpose:
        if not source or len(source) > 256:
            raise ValueError("Укажите источник документа (до 256 знаков)")
        result.update(purpose=purpose, source=source)
    return result


def matrix(examples: Sequence) -> dict:
    scenarios = (*SCENARIOS, ("", "Не указан"))
    if rust is not None:
        cells, checked, repeated = rust.coverage_matrix(examples, class_table(), list(dict(SCENARIOS)), list(dict(CHECKS)))
        return {
            "scenarios": scenarios,
            "rows": [{"title": title, "cells": row} for (title, _, _), row in zip(CLASSES, cells, strict=True)],
            "checks": [(label, n) for (_, label), n in zip(CHECKS, checked, strict=True)],
            "repeated": repeated,
        }
    counts: Counter = Counter()
    checked: Counter = Counter()
    repeated = 0
    for row in examples:
        scenario = row.metadata.get("scenario", "")
        scenario = scenario if scenario in dict(SCENARIOS) else ""
        checked.update(set(row.metadata.get("checks", ())) & dict(CHECKS).keys())
        entities: dict[int, list[dict]] = {}
        for span in row.spans:
            entities.setdefault(span["entity"], []).append(span)
        repeated += sum(len(mentions) > 1 for mentions in entities.values())
        present = {
            title for mentions in entities.values()
            for title in entity_classes((EntityType(s["type"]), s.get("origin", ""), s.get("secret_context", "")) for s in mentions)
        }
        counts.update((title, scenario) for title in present)
    return {
        "scenarios": scenarios,
        "rows": [{"title": title, "cells": [counts[title, scenario] for scenario, _ in scenarios]} for title, _, _ in CLASSES],
        "checks": [(label, checked[key]) for key, label in CHECKS],
        "repeated": repeated,
    }


def independence(rows):
    """Control coverage by distinct document, without exposing document identifiers."""
    sources = {}
    missing = {}
    for row in rows:
        if row.metadata.get("purpose") != "control":
            continue
        entities = {}
        for span in row.spans:
            entities.setdefault(span["entity"], []).append(span)
        for mentions in entities.values():
            for title in entity_classes((EntityType(m["type"]), m.get("origin", ""), m.get("secret_context", ""))
                                        for m in mentions):
                sources.setdefault(title, Counter())[row.metadata.get("source")] += 1
                missing.setdefault(title, Counter())[row.metadata.get("scenario")] += 1
    result = []
    for title, _, target in CLASSES:
        if target is None:
            continue
        counts = sources.get(title, Counter())
        total = sum(counts.values())
        scenario = min(SCENARIOS, key=lambda pair: missing.get(title, {}).get(pair[0], 0))[1]
        result.append((title, len(counts.keys() - {None, ""}), total,
                       round(100 * max(counts.values(), default=0) / total) if total else 0, scenario))
    return result
