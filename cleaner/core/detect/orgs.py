"""Русские организации по организационно-правовой форме и названию в кавычках.

Дополнение к слою 4: у русской модели слоя 4 нет метки организации, а GLiNER обучен на английском.
Правило детерминированное, поэтому работает как слой 1 и не отключается.
"""
from __future__ import annotations

from cleaner.core.detect.base import DetectContext
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "rules"


def legal_form(value: str) -> str:
    return rust.org_legal_form(value)


def legal_forms_differ(forms) -> bool:
    return len({legal_form(value) for value in forms} - {""}) > 1


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return [Span(start, end, EntityType.ORG, name) for start, end in rust.detect_orgs(text)]
