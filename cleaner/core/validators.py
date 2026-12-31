"""Контрольные суммы номеров. Все функции, кроме iban, принимают строку из одних цифр."""
from __future__ import annotations

from cleaner.native import rust

_INN10 = (2, 4, 10, 3, 5, 9, 4, 6, 8)
_INN12_FIRST = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
_INN12_SECOND = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
_ACCOUNT_WEIGHTS = (7, 1, 3) * 8


def luhn(digits: str) -> bool:
    return rust.valid("luhn", digits, "")


def inn(digits: str) -> bool:
    return rust.valid("inn", digits, "")


def snils(digits: str) -> bool:
    return rust.valid("snils", digits, "")


def ogrn(digits: str) -> bool:
    return rust.valid("ogrn", digits, "")


def bank_account(account: str, bik: str) -> bool:
    """Ключ расчётного или корреспондентского счёта с БИК."""
    return rust.valid("bank_account", account, bik)


def iban(value: str) -> bool:
    return rust.valid("iban", value, "")
