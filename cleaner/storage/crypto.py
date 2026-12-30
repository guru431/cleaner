"""Шифрование содержимого: AES-256-GCM. У каждого чата свой ключ, его оборачивает главный ключ."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
    if rust is not None:
        return rust.new_key()
    return AESGCM.generate_key(bit_length=256)


def seal(key: bytes, data: bytes, aad: str) -> bytes:
    """Шифрует data; aad привязывает шифртекст к месту хранения (таблица, столбец, строка)."""
    if rust is not None:
        return rust.seal(key, data, aad)
    nonce = os.urandom(_NONCE)
    return nonce + AESGCM(key).encrypt(nonce, data, aad.encode("utf-8"))


def unseal(key: bytes, blob: bytes, aad: str) -> bytes:
    try:
        if rust is not None:
            return rust.unseal(key, blob, aad)
        return AESGCM(key).decrypt(blob[:_NONCE], blob[_NONCE:], aad.encode("utf-8"))
    except (InvalidTag, ValueError) as exc:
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
    if rust is not None:
        return rust.seal_token(secret, data, aad)
    key = hmac.digest(secret, b"cleaner/chat-token/aead/v2", "sha256")
    return _TOKEN_MAGIC + seal(key, data, aad)


def unseal_token(secret: bytes, blob: bytes, aad: str) -> bytes:
    if rust is not None:
        try:
            return rust.unseal_token(secret, blob, aad)
        except ValueError as exc:
            raise CryptoError("данные не расшифровываются: другой ключ или повреждение") from exc
    if not blob.startswith(_TOKEN_MAGIC):
        return unseal(secret, blob, aad)
    key = hmac.digest(secret, b"cleaner/chat-token/aead/v2", "sha256")
    return unseal(key, blob[len(_TOKEN_MAGIC):], aad)


def seal_receipt(secret: bytes, data: bytes, context: str) -> str:
    if rust is not None:
        return rust.seal_receipt(secret, data, context)
    return base64.urlsafe_b64encode(seal_token(secret, data, context)).decode("ascii")


def open_receipt(secret: bytes, receipt: str, context: str) -> tuple[bytes, str]:
    if rust is not None:
        return rust.open_receipt(secret, receipt, context)
    blob = base64.b64decode(receipt, altchars=b"-_", validate=True)
    return unseal_token(secret, blob, context), hashlib.sha256(blob).hexdigest()


def _from_passphrase(passphrase: str, salt: bytes, *, legacy: bool = False) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15 if legacy else 2**17, r=8, p=1).derive(passphrase.encode("utf-8"))


def export_key(key: bytes, passphrase: str) -> bytes:
    """Главный ключ в файл для переноса: зашифрован ключом из пароля (scrypt)."""
    if rust is not None:
        return rust.export_key(key, passphrase)
    salt = os.urandom(_SALT)
    return _EXPORT_MAGIC + salt + seal(_from_passphrase(passphrase, salt), key, "key-export")


def import_key(blob: bytes, passphrase: str) -> bytes:
    offset = len(_EXPORT_MAGIC) + _SALT
    if not blob.startswith((_EXPORT_MAGIC, _LEGACY_EXPORT)) or len(blob) != offset + _NONCE + 32 + 16:
        raise CryptoError("это не файл ключа Cleaner")
    if rust is not None:
        try:
            return rust.import_key(blob, passphrase)
        except ValueError as exc:
            raise CryptoError("данные не расшифровываются: другой ключ или повреждение") from exc
    salt = blob[len(_EXPORT_MAGIC):offset]
    return unseal(_from_passphrase(passphrase, salt, legacy=blob.startswith(_LEGACY_EXPORT)),
                  blob[offset:], "key-export")
