"""Вытеснение производных оригиналов при удалении чата. Таблицы без владельца очищаются целиком."""
from cleaner.native import rust

_leases = rust.ChatLeases()
lease_of = _leases.lease_of
invalidate_chat = _leases.invalidate_chat
forget_chat = rust.forget_chat
clear_strings = rust.clear_strings
