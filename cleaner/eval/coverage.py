"""Покрытие собственного эталона: только счётчики и явные отметки проверившего."""
from __future__ import annotations

from collections.abc import Sequence

from cleaner.eval.metrics import CLASSES, class_table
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
    return rust.eval_metadata(scenario, checks, purpose, source, dict(SCENARIOS), dict(CHECKS))


def matrix(examples: Sequence) -> dict:
    scenarios = (*SCENARIOS, ("", "Не указан"))
    cells, checked, repeated = rust.coverage_matrix(examples, class_table(), list(dict(SCENARIOS)), list(dict(CHECKS)))
    return {
        "scenarios": scenarios,
        "rows": [{"title": title, "cells": row} for (title, _, _), row in zip(CLASSES, cells, strict=True)],
        "checks": [(label, n) for (_, label), n in zip(CHECKS, checked, strict=True)],
        "repeated": repeated,
    }


def independence(rows):
    """Control coverage by distinct document, without exposing document identifiers."""
    targets = [title for title, _, target in CLASSES if target is not None]
    return rust.eval_independence(rows, class_table(), targets, SCENARIOS)
