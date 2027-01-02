"""Шифрование содержимого: AES-256-GCM. У каждого чата свой ключ, его оборачивает главный ключ."""
from __future__ import annotations

from cleaner.native import rust

MASTER_KEY_ENV = rust.storage.MASTER_KEY_ENV
_TOKEN_MAGIC = rust.TOKEN_MAGIC


class CryptoError(Exception):
    """Ключ не тот, данные повреждены или ключ задан неверно."""


# Типы ошибок и формат ранее сохранённых данных остаются общими для CLI и репозитория.
new_key = rust.new_key
encode_key = rust.storage.encode_key
seal = rust.seal
unseal = rust.unseal
seal_token = rust.seal_token
unseal_token = rust.unseal_token
seal_receipt = rust.seal_receipt
open_receipt = rust.open_receipt
export_key = rust.export_key
import_key = rust.import_key
key_line = rust.storage.key_line
master_key_from_env = rust.storage.master_key_from_env
