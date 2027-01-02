"""Общие типы ядра очистки."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import NamedTuple

from cleaner.native import rust


# Один порядок типов для подмен, восстановления, справочника и метрик QA-3.
EntityType = Enum("EntityType", [(name, name) for name in rust.TYPES.split("|")], type=str, module=__name__)


class Policy(str, Enum):
    MASK = "mask"      # скрывать и восстанавливать
    HIDE = "hide"      # скрывать без восстановления
    BLOCK = "block"    # блокировать выдачу
    OFF = "off"        # не искать


STRICT_TYPES, STRICTNESS, _DEFAULT_POLICIES = rust.policy_catalog(EntityType, Policy)


def default_policies() -> dict[EntityType, Policy]:
    return _DEFAULT_POLICIES.copy()


Span = rust.Span


@dataclass
class Entity:
    id: str
    type: EntityType
    number: int
    key: str                   # канонический ключ
    restore_value: str         # что подставляется при восстановлении метки
    origin: str                # detector | manual | dictionary
    forms: list[str] = field(default_factory=list)   # написания, которые ищутся в текстах чата
    parts: dict[str, str] = field(default_factory=dict)     # части ФИО: last, first, middle -> начальная форма
    words: list[str] = field(default_factory=list)          # прочие слова имени: латиница, нераспознанные
    restore_rank: int = 0                                   # полнота значения для восстановления (раздел 5.9)


class Surrogate(NamedTuple):
    entity_id: str
    original: str | None = None    # None — брать Entity.restore_value
    kind: str = "label"            # label | ip | ip6 | host | mac | sid


@dataclass(frozen=True)
class ChatRule:
    action: str                    # mask | unmask
    value: str
    type: EntityType | None = None
    bounds: str = "none"           # none — где угодно (выделение); strict | letters — как написания сущности (смена типа)


CacheLease = rust.CacheLease


@dataclass
class ChatState:
    """Всё, что чат помнит о заменах. Хранение — забота модуля storage."""

    chat_id: str
    net_key: bytes                                                   # ключ перестановки адресов
    label_style: str = "angle"                                       # angle | square
    entities: dict[str, Entity] = field(default_factory=dict)        # id -> сущность
    surrogates: dict[str, Surrogate] = field(default_factory=dict)   # текст замены -> чья она
    issued: dict[str, str] = field(default_factory=dict)             # «id сущности|вид» -> выданная замена
    rules: list[ChatRule] = field(default_factory=list)
    key_alias: dict[str, str] = field(default_factory=dict)          # «ТИП:ключ» -> id сущности после объединения
    reserved_names: set[str] = field(default_factory=set)
    foreign_labels: set[str] = field(default_factory=set)            # строки вида метки, пришедшие извне
    counters: dict[str, int] = field(default_factory=dict)
    net6: dict[str, int] = field(default_factory=dict)               # подсеть /64 -> её номер
    written: bool = False      # режим написаний (чат шлюза): каждое написание — своя замена, восстанавливается точно
    surrogate_held: dict[str, tuple[EntityType, ...] | None] = field(default_factory=dict)
    person_splits: dict[str, dict[str, str]] = field(default_factory=dict)
    cache_lease: CacheLease | None = field(default=None, repr=False, compare=False, metadata={"persistent": False})

    def __post_init__(self) -> None:
        # Удаление должно отозвать и снимок, который ещё ни разу не обращался к кэшу.
        from cleaner.core.cache import lease_of

        lease_of(self)


@dataclass(frozen=True)
class DictEntry:
    type: EntityType
    value: str
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class CustomPattern:
    name: str
    regex: str
    type: EntityType


@dataclass(frozen=True)
class Settings:
    """Общие для всех чатов настройки. Значения never — в нижнем регистре."""

    always: tuple[DictEntry, ...] = ()
    never: frozenset[str] = frozenset()
    patterns: tuple[CustomPattern, ...] = ()
    policies: Mapping[EntityType, Policy] = field(default_factory=default_policies)
    internal_suffixes: tuple[str, ...] = ()
