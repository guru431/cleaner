"""Вид меток."""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

from cleaner.core.detect.base import load_builtin
from cleaner.core.entities import hostmap
from cleaner.core.types import ChatState, EntityType
from cleaner.native import rust

_STYLES = {"angle": ("<", ">"), "square": ("[[", "]]")}

# Любая строка, оформленная как метка, — в том числе пришедшая извне.
SHAPE = re.compile(r"<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\]", re.IGNORECASE)
_HTML_OPEN = r"(?i:&lt;|&#0*60;|&#x0*3c;)"
_HTML_CLOSE = r"(?i:&gt;|&#0*62;|&#x0*3e;)"
_WRAPPED_TYPE = r"(?P<type>[a-zA-Z]+(?:_[a-zA-Z]+)*)_(?P<num>\d+)"
WRAPPED = re.compile(rf"(?:<|{_HTML_OPEN}|\[\[){_WRAPPED_TYPE}(?:>|{_HTML_CLOSE}|\]\])")
_TYPES = "|".join(t.value.replace("_", r"\\?_") for t in sorted(EntityType, key=lambda t: -len(t.value)))
DAMAGED = re.compile(rf"(?<!\[)\[(?:{_TYPES})[_-]\d+\](?!\])|<(?:{_TYPES})-\d+>", re.I)
TOLERANT = re.compile(
    rf"(?:(?P<open>\\?<|{_HTML_OPEN}|\\?\[\\?\[)\s*|(?<![\w<\[]))"
    rf"(?P<type>(?ai:{_TYPES}))\s*\\?_\s*(?P<num>\d+)(?!\d)"
    rf"(?:\s*(?P<close>\\?>|{_HTML_CLOSE}|\\?\]\\?\])|(?!\w))"
)
_DOMAIN_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)+")


def format_label(style: str, type_: EntityType, number: int | str) -> str:
    left, right = _STYLES[style]
    return f"{left}{type_.value}_{number}{right}"


def bare_label(match: re.Match[str]) -> str:
    digits = match.group("num")
    if rust is not None:
        return rust.bare_label(match.group("type"), digits)
    if not digits.isascii():
        digits = "".join(str(unicodedata.decimal(c)) for c in digits)
    kind = match.group("type").replace("\\", "").upper()
    return f"{kind}_{digits.lstrip('0') or '0'}"


@lru_cache(maxsize=65536)
def _domain_name(value: str, suffixes: tuple[str, ...]) -> bool:
    """Значение метки — доменное имя (domain_labels). Ответ для значения не меняется, а спрашивают его при каждой сборке
    восстановления, и поток ответа собирает её на каждом куске (hostmap.has_known_suffix)."""
    return bool(_DOMAIN_NAME.fullmatch(value)) and hostmap._known_suffix(value, suffixes) and not hostmap.code_like(
        value, load_builtin().ambiguous_suffixes
    )


def domain_labels(state: ChatState) -> set[str]:
    """Метки, которые стоят вместо доменного имени, — как выданы. Значение сущности — имя с точкой и известным суффиксом,
    которое слой 3 взял бы именем и в тексте (кусок имени, который задело выделение, — <TERM_1> из host-1.<TERM_1>; домен,
    которому дали другой тип, — <ORG_1> из host-1.<ORG_1>), а не файл или код (hostmap.code_like: deploy.sh, setup.py —
    .sh и .py тоже домены верхнего уровня), или метка кончает записанное имя (домен с неизвестным суффиксом из адреса
    ссылки). Доменом их считают и конвейер — имя рядом с меткой и адрес e-mail (5.4, 5.10), — и восстановление — хост
    ссылки (7)."""
    domains = set()
    suffixes = hostmap.active_suffixes()
    if rust is not None:
        return rust.domain_labels(state, suffixes, _domain_name, SHAPE)
    for fake, surrogate in state.surrogates.items():
        if surrogate.kind == "label":
            if _domain_name(state.entities[surrogate.entity_id].restore_value, suffixes):
                domains.add(fake)
        elif surrogate.kind == "host":
            last = fake.rsplit(".", 1)[-1]
            if last != fake and SHAPE.fullmatch(last):
                domains.add(last)
    return domains
