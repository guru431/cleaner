"""Общее для слоёв распознавания: контекст и встроенные списки."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from cleaner.core.types import CacheLease, EntityType, Settings, Span
from cleaner.native import rust

_DATA = Path(__file__).resolve().parents[2] / "data"


class DetectorError(Exception):
    """Слой не смог отработать; очистка должна быть прервана."""


class StrictConfigError(DetectorError):
    """Текущая конфигурация не позволяет безопасно очистить .env."""


@dataclass(frozen=True)
class Builtin:
    well_known_domains: frozenset[str]
    generic_labels: frozenset[str]
    builtin_accounts: frozenset[str]
    ambiguous_suffixes: frozenset[str]
    tenant_suffixes: frozenset[str]


@lru_cache(maxsize=1)
def load_builtin() -> Builtin:
    return rust.builtin_lists(_DATA, Builtin)


@dataclass(frozen=True)
class DetectContext:
    settings: Settings
    known: Iterable[tuple[str, EntityType]] = ()     # написания сущностей чата
    manual: tuple[tuple[str, EntityType, str], ...] = ()    # значения, которые пользователь велел скрывать, и их границы
    unmask: frozenset[str] = frozenset()               # значения, с которых пользователь снял замену
    issued_domains: frozenset[str] = frozenset()       # подмены доменов и метки доменных имён: «domain-1.example», «<org_1>»
    issued_names: frozenset[str] = frozenset()         # подмены частей имён: «host-1», «sub-2»
    builtin: Builtin = field(default_factory=load_builtin)
    cache_lease: CacheLease | None = field(default=None, repr=False, compare=False)


class Detector(Protocol):
    name: str

    def detect(self, text: str, ctx: DetectContext) -> list[Span]: ...
