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


# Отпечатки используют ту же канонизацию, что и журнал. cache_control
# верхнего уровня может перемещаться без изменения отпечатка блока.
canonical = rust.agent_canonical
block_digest = rust.block_digest
conversation_id = rust.conversation_id


def chat_secret(dek: bytes) -> bytes:
    """Ключ отпечатков блоков — свой у каждого чата, выведенный из его ключа."""
    return rust.ledger_key(dek, False)


def conversation_secret(global_key: bytes) -> bytes:
    return rust.ledger_key(global_key, True)


placeholder = rust.agent_marker
