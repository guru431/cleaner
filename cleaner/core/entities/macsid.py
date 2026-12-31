"""Подмены MAC-адресов и SID."""
from __future__ import annotations

import re

from cleaner.native import rust

SID = re.compile(r"S-1-5-21-(\d+-\d+-\d+)(?:-(\d+))?")

_MAC_SEPARATED = (
    r"(?<![\w:.-])[0-9A-Fa-f]{2}(?P<separator>[:-])[0-9A-Fa-f]{2}"
    r"(?:(?P=separator)[0-9A-Fa-f]{2}){4}(?!\w|[:-]\w)"
    r"|(?<![\w.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?!\w|\.\w)"
)
_MAC_PLAIN = r"(?<!\w)[0-9A-Fa-f]{12}(?!\w)"
MAC_SEPARATED = re.compile(_MAC_SEPARATED)
MAC = re.compile(_MAC_SEPARATED + "|" + _MAC_PLAIN)
MAC_FIELD = re.compile(
    _MAC_SEPARATED + r"|(?<!\w)(?i:MAC(?:[- ]адрес)?)[ \t]*[:=]?[ \t]+(?P<plain>" + _MAC_PLAIN + ")"
    r"|(?<!\w)(?i:MAC(?:[- ]адрес)?)[ \t]*[:=](?P<compact>" + _MAC_PLAIN + ")"
)


def mac_key(value: str) -> str:
    return rust.canonical("MAC", value)


def style_of(value: str) -> str:
    """Вид записи: разделитель и регистр, например ':U' или '-l'."""
    return rust.mac_style(value)


def fake_mac(number: int, style: str) -> str:
    """Адрес из локально администрируемого диапазона в заданном виде записи."""
    return rust.fake_mac(number, style)


def fake_sid_prefix(number: int) -> str:
    return rust.fake_sid_prefix(number)
