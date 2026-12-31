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


def legal_form(value: str) -> str:
    return rust.org_legal_form(value)


def legal_forms_differ(forms) -> bool:
    return len({legal_form(value) for value in forms} - {""}) > 1
_ORG = re.compile(rf"(?<!\w){_FORMS}\s*{_QUOTED}", re.IGNORECASE)


def detect(text: str, ctx: DetectContext) -> list[Span]:
    return [Span(start, end, EntityType.ORG, name) for start, end in rust.detect_orgs(text)]
