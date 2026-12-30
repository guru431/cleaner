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
    if rust is not None:
        return rust.canonical("MAC", value)
    return re.sub(r"[^0-9A-Fa-f]", "", value).lower()


def style_of(value: str) -> str:
    """Вид записи: разделитель и регистр, например ':U' или '-l'."""
    if rust is not None:
        return rust.mac_style(value)
    separator = "." if "." in value else ":" if ":" in value else "-" if "-" in value else ""
    return separator + ("U" if any(char in "ABCDEF" for char in value) else "l")


def fake_mac(number: int, style: str) -> str:
    """Адрес из локально администрируемого диапазона в заданном виде записи."""
    if rust is not None:
        return rust.fake_mac(number, style)
    digits = f"020000{number:06x}"
    separator = style[:-1]
    step = 4 if separator == "." else 2
    text = separator.join(digits[i:i + step] for i in range(0, 12, step))
    return text.upper() if style.endswith("U") else text


def fake_sid_prefix(number: int) -> str:
    if rust is not None:
        return rust.fake_sid_prefix(number)
    return f"S-1-5-21-1111111111-2222222222-{3333333330 + number}"
