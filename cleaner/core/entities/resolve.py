"""Сопоставление фрагментов с сущностями чата и выдача замен."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from cleaner.core.detect import infra
from cleaner.core.detect.merge import NAME_WORDS, MergedSpan
from cleaner.core.entities import hostmap, names, netmap, ops
from cleaner.core.types import STRICTNESS, ChatState, Entity, EntityType, Settings, Surrogate
from cleaner.native import rust

T = EntityType


@dataclass(frozen=True)
class ResolvedSpan:
    start: int
    end: int
    entity_id: str
    surrogate: str
    sources: tuple[str, ...]
    validated: bool = False             # MergedSpan.validated
    # Типы автоматических находок, скрытых в фрагменте под меткой другого типа (телефон внутри пароля или выделения):
    # их политика «блокировать» блокирует выдачу и так (pipeline._held, FR-4.2).
    held: tuple[EntityType, ...] = ()


def canonical_key(type_: EntityType, value: str) -> str:
    """Ключ, по которому разные написания одного значения сводятся к одной сущности."""
    return rust.org_key(value) if type_ is T.ORG else rust.canonical(type_, value)


def validate_structured_aliases(type_: EntityType | None, value: str, aliases: tuple[str, ...]) -> None:
    if not aliases:
        return
    forms = (value, *aliases)
    valid = rust.valid_aliases(type_ or "", forms)
    if not valid:
        raise ValueError("Варианты должны иметь тот же формат. Для IP нужна та же версия и длина префикса, для SID — префикс без RID.")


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


class Resolver:
    """Один проход по тексту: находит или создаёт сущности и выдаёт им замены."""

    def __init__(self, state: ChatState, settings: Settings, text: str, generic_labels: frozenset[str], *,
                 reserve_text_labels: bool = True):
        self.state = state
        self.settings = settings
        self.text = text
        self.generic = generic_labels
        self.reserve_text_labels = reserve_text_labels
        self.name_rules = name_rules((r.value, r.type) for r in state.rules if r.action == "mask")

    def run(self, text: str, spans: list[MergedSpan], people: dict[str, str] | None = None) -> list[ResolvedSpan]:
        """Снимок, выдача замен и публикация изменений выполняются за один проход в Rust."""
        return rust.resolve_entities(
            self, text, spans, people or {}, (T, Entity, Surrogate, ResolvedSpan),
            (netmap.MAPPED_DOTTED, NAME_WORDS, hostmap.MAX_NAME, STRICTNESS, hostmap.parts),
            ops.open_values(self.state, self.settings),
        )

    # Морфологический словарь и список суффиксов общие с детекторами.
    @staticmethod
    def mention(value: str):
        return names.analyses(names.parse(value))

    def split_name(self, value: str, precedes: bool) -> tuple[list[str], str]:
        return name_parts(value, precedes, self.name_rules)

    @staticmethod
    def reserve_names(state: ChatState, text: str) -> None:
        state.reserved_names.update(rust.reserve_names([text.lower()], False))
