"""Шифрование содержимого: AES-256-GCM. У каждого чата свой ключ, его оборачивает главный ключ."""
from __future__ import annotations

import os
from collections.abc import Mapping

from cleaner.native import rust

MASTER_KEY_ENV = "CLEANER_MASTER_KEY"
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


def key_line(key: bytes) -> str:
    return f"{MASTER_KEY_ENV}={encode_key(key)}"


def master_key_from_env(environ: Mapping[str, str] = os.environ) -> bytes:
    return rust.storage.master_key(MASTER_KEY_ENV, environ.get(MASTER_KEY_ENV, ""))
