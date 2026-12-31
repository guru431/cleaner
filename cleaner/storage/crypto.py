"""Шифрование содержимого: AES-256-GCM. У каждого чата свой ключ, его оборачивает главный ключ."""
from __future__ import annotations

import base64
import os
from collections.abc import Mapping

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from cleaner.native import rust

MASTER_KEY_ENV = "CLEANER_MASTER_KEY"
_NONCE = 12
_LEGACY_EXPORT = b"CLEANERKEY1"
_EXPORT_MAGIC = b"CLEANERKEY2"
_TOKEN_MAGIC = b"CLRTOK2\0"
_SALT = 16


class CryptoError(Exception):
    """Ключ не тот, данные повреждены или ключ задан неверно."""


def new_key() -> bytes:
    return rust.new_key()


def seal(key: bytes, data: bytes, aad: str) -> bytes:
    """Шифрует data; aad привязывает шифртекст к месту хранения (таблица, столбец, строка)."""
    return rust.seal(key, data, aad)


def unseal(key: bytes, blob: bytes, aad: str) -> bytes:
    try:
        return rust.unseal(key, blob, aad)
    except ValueError as exc:
        raise CryptoError("данные не расшифровываются: другой ключ или повреждение") from exc


def encode_key(key: bytes) -> str:
    return base64.b64encode(key).decode("ascii")


def key_line(key: bytes) -> str:
    return f"{MASTER_KEY_ENV}={encode_key(key)}"


def master_key_from_env(environ: Mapping[str, str] = os.environ) -> bytes:
    value = environ.get(MASTER_KEY_ENV, "")
    if not value:
        raise CryptoError(f"не задана переменная {MASTER_KEY_ENV}")
    try:
        key = base64.b64decode(value, validate=True)
    except ValueError as exc:           # binascii.Error, а для не-ASCII — сам ValueError
        raise CryptoError(f"{MASTER_KEY_ENV} — не base64") from exc
    if len(key) != 32:
        raise CryptoError(f"{MASTER_KEY_ENV} должна содержать 32 байта")
    return key


def seal_token(secret: bytes, data: bytes, aad: str) -> bytes:
    return rust.seal_token(secret, data, aad)


def unseal_token(secret: bytes, blob: bytes, aad: str) -> bytes:
    try:
        return rust.unseal_token(secret, blob, aad)
    except ValueError as exc:
        raise CryptoError("данные не расшифровываются: другой ключ или повреждение") from exc


def seal_receipt(secret: bytes, data: bytes, context: str) -> str:
    return rust.seal_receipt(secret, data, context)


def open_receipt(secret: bytes, receipt: str, context: str) -> tuple[bytes, str]:
    return rust.open_receipt(secret, receipt, context)


def _from_passphrase(passphrase: str, salt: bytes, *, legacy: bool = False) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15 if legacy else 2**17, r=8, p=1).derive(passphrase.encode("utf-8"))


def export_key(key: bytes, passphrase: str) -> bytes:
    """Главный ключ в файл для переноса: зашифрован ключом из пароля (scrypt)."""
    return rust.export_key(key, passphrase)


def import_key(blob: bytes, passphrase: str) -> bytes:
    offset = len(_EXPORT_MAGIC) + _SALT
    if not blob.startswith((_EXPORT_MAGIC, _LEGACY_EXPORT)) or len(blob) != offset + _NONCE + 32 + 16:
        raise CryptoError("это не файл ключа Cleaner")
    try:
        return rust.import_key(blob, passphrase)
    except ValueError as exc:
        raise CryptoError("данные не расшифровываются: другой ключ или повреждение") from exc
