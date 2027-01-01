"""Слой 3: адреса, имена узлов, учётные записи, SID, LDAP-имена."""
from __future__ import annotations

from functools import lru_cache

from cleaner.core.detect.base import Builtin, DetectContext, load_builtin
from cleaner.core.entities import hostmap
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "infra"

# Логин-заглушка в примере пути («/Users/name/», «C:\Users\username\» в описаниях инструментов агентов) — не учётная запись.
_PROFILE_PLACEHOLDERS = frozenset(
    {"name", "username", "user", "yourname", "your_name", "you", "login", "имя", "логин", "пользователь"}
)


@lru_cache(maxsize=16)
def _longest(listed: frozenset[str]) -> int:
    return max(map(len, listed), default=0)


@lru_cache(maxsize=16)
def _native_domains(builtin: Builtin):
    return rust.DomainRules(builtin.well_known_domains, builtin.generic_labels, builtin.ambiguous_suffixes,
                            builtin.tenant_suffixes)


def tenant_suffix(value: str) -> int:
    """Число частей суффикса арендатора у имени под общеизвестным доменом (_tenant; 0 — имя не арендатора). У такого
    имени подменяются только части слева от суффикса, а сам он остаётся открытым (resolve.name_parts): облачный домен
    вендора — не сущность, и его служебные имена в других текстах чата не скрываются."""
    builtin = load_builtin()
    return _native_domains(builtin).tenant_suffix(value, hostmap.private_suffix)


def well_known(value: str, ctx: DetectContext) -> bool:
    """Общеизвестное имя или имя из списка «никогда не скрывать», включая поддомены. Ресурс организации под
    общеизвестным доменом — с меткой арендатора (_tenant) — общеизвестным не считается, если его нет в списке «никогда не
    скрывать». Суффиксы сверяются справа и не длиннее самого длинного значения списков: цепочка из тысяч частей
    («abc.def.…») иначе проверялась бы квадратичное время. «\\.» и «\\\\.» — точка."""
    never = ctx.settings.never
    return _native_domains(ctx.builtin).well_known(value, never, _longest(never), hostmap.private_suffix)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    psl = (hostmap.private_suffix, hostmap.has_known_suffix, hostmap.split_name, _longest(ctx.settings.never))
    hits = rust.detect_infra(text, ctx, _native_domains(ctx.builtin), psl, _PROFILE_PLACEHOLDERS)
    return [Span(start, end, EntityType(kind), name, validated=validated) for start, end, kind, validated in hits]
