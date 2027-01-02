"""Сопоставление фрагментов с сущностями чата и выдача замен."""
from __future__ import annotations

from collections.abc import Iterable

from cleaner.core.detect import infra
from cleaner.core.entities import hostmap, netmap
from cleaner.core.types import EntityType
from cleaner.native import rust

Resolver = rust.Resolver
ResolvedSpan = rust.ResolvedSpan


def canonical_key(type_: EntityType, value: str) -> str:
    """Ключ, по которому разные написания одного значения сводятся к одной сущности."""
    return rust.canonical_entity(type_, value)


def validate_structured_aliases(type_: EntityType | None, value: str, aliases: tuple[str, ...]) -> None:
    rust.validate_aliases(type_ or "", value, aliases)


def name_parts(value: str, precedes: bool, ruled: Iterable[str] = ()) -> tuple[list[str], str]:
    """Части имени через точку слева от домена и домен (5.10): в части имени перед заменой и в части без точки домена нет.
    По ним ядро выдаёт подмены и определяет типы частей адреса. У имени арендатора
    (infra.tenant_suffix: «romashka-sql.database.windows.net») домена тоже нет: части — слева от суффикса арендатора, а
    сам суффикс остаётся в подмене как есть. ruled — значения правил пользователя «скрывать» типа HOST или DOMAIN
    (name_rules): правило на суффиксе арендатора или его целых частях («windows.net», «database.windows.net») велит
    скрыть и суффикс, и имя делится как обычное (hostmap.parts) — иначе значение правила здесь оставалось бы открытым."""
    return rust.name_parts(value, precedes, ruled, infra.tenant_suffix, hostmap.parts)


def name_rules(rules: Iterable[tuple[str, EntityType | None]]) -> frozenset[str]:
    """Значения правил «скрывать» типа HOST и DOMAIN — через точку и в нижнем регистре (name_parts)."""
    return frozenset(rust.name_rules(rules))


def entity_key(type_: EntityType, value: str, *, written: bool = False) -> str:
    return rust.entity_key(type_, value, written, netmap.MAPPED_DOTTED)
