"""Правила журнала отправленного (спецификация 2026-10-28, раздел 7): отпечатки блоков и разговоров, пометки удержанных
блоков. Открытый хэш не годится: по нему подбирается известный пароль, — отпечатки считаются HMAC."""
from __future__ import annotations


from cleaner.native import rust

# Причины удержания блока (7.4): постоянный текст — пометка повторяется дословно от хода к ходу.
REASONS = {
    "media": "изображение или файл не передаётся",
    "blocked": "содержит значение типа {type}",
    "failed": "очистка не выполнена",
    "address": "содержит частный или локальный адрес, совпавший с выданной подменой, — он может быть настоящим адресом другого узла",
}


def canonical(node: object) -> bytes:
    """Канонический JSON: ключи по порядку, без пробелов. cache_control блока верхнего уровня не входит — агент
    переносит его с блока на блок от хода к ходу (проверка 18.1d)."""
    return rust.agent_canonical(node)


def block_digest(secret: bytes, protocol: str, role: str, kind: str, node: object) -> str:
    return rust.block_digest(secret, protocol, role, kind, canonical(node)).hex()


def conversation_id(secret: bytes, key_id: str, first: object, *, session: str = "", epoch: int = 0) -> str:
    """Stable client conversation id plus first user message and key. Without an id, first-message fallback is scoped
    to the key's persistent reset epoch. Keeping epoch zero's encoding lets existing fallback histories resume."""
    return rust.conversation_id(secret, key_id, canonical(first), session, epoch).hex()


def chat_secret(dek: bytes) -> bytes:
    """Ключ отпечатков блоков — свой у каждого чата, выведенный из его ключа."""
    return rust.ledger_key(dek, False)


def conversation_secret(global_key: bytes) -> bytes:
    return rust.ledger_key(global_key, True)


def placeholder(reason: str) -> str:
    return f"[Cleaner: блок не передан — {reason}]"
