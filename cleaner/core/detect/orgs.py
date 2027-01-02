"""Русские организации по организационно-правовой форме и названию в кавычках.

Дополнение к слою 4: у русской модели слоя 4 нет метки организации, а GLiNER обучен на английском.
Правило детерминированное, поэтому работает как слой 1 и не отключается.
"""
from cleaner.native import rust

name = "rules"
legal_form = rust.org_legal_form
legal_forms_differ = rust.legal_forms_differ
detect = rust.detect_orgs
