"""Русские организации по организационно-правовой форме и названию в кавычках.

Дополнение к слою 4: у русской модели слоя 4 нет метки организации, а GLiNER обучен на английском.
Правило детерминированное, поэтому работает как слой 1 и не отключается.
"""
from __future__ import annotations

import re

from cleaner.core.detect.base import DetectContext
from cleaner.core.types import EntityType, Span
from cleaner.native import rust

name = "rules"

_FORMS = (
    r"(?:ООО|ОАО|ЗАО|ПАО|НАО|АО|ИП|ФГУП|ФГБУ|ФГБОУ|ГУП|МУП|ГБУ|МБУ|АНО|НКО|ТОО|ТСЖ|СНТ"
    r"|Обществ(?:о|а|у|ом|е) с ограниченной ответственностью"
    r"|(?:(?:Публичн|Непубличн|Закрыт|Открыт)(?:ое|ого|ому|ым|ом) )?"
    r"акционерн(?:ое|ого|ому|ым|ом) обществ(?:о|а|у|ом|е))"
)
_QUOTED = r'(?:«[^»\n]{1,80}»|"[^"\n]{1,80}"|\\"[^"\n]{1,80}(?<!\\)\\"|„[^“”\n]{1,80}[“”]|“[^”\n]{1,80}”)'
LEGAL_PREFIX = re.compile(rf"^{_FORMS}\s*(?={_QUOTED})", re.IGNORECASE)


def legal_form(value: str) -> str:
    if rust is not None:
        return rust.org_legal_form(value)
    match = LEGAL_PREFIX.match(value)
    if not match:
        return ""
    form = match.group().strip().casefold()
    if "ограниченной ответственностью" in form:
        return "ооо"
    if "акционерн" in form:
        for stem, abbreviation in (("непубличн", "нао"), ("публичн", "пао"), ("закрыт", "зао"), ("открыт", "оао")):
            if form.startswith(stem):
                return abbreviation
        return "ао"
    return form


def legal_forms_differ(forms) -> bool:
    return len({legal_form(value) for value in forms} - {""}) > 1
_ORG = re.compile(rf"(?<!\w){_FORMS}\s*{_QUOTED}", re.IGNORECASE)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    if rust is not None:
        return [Span(start, end, EntityType.ORG, name) for start, end in rust.detect_orgs(text)]
    return [Span(m.start(), m.end(), EntityType.ORG, name) for m in _ORG.finditer(text)]
