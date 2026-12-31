"""Поиск выданных замен в тексте.

Кандидаты находятся несколькими шаблонами по виду (метка, адрес, MAC, SID, имя через точку)
и сверяются с таблицей замен словарём — время не зависит от размера таблицы.
"""
from __future__ import annotations

import threading
from collections import OrderedDict

from cleaner.core.entities import hostmap
from cleaner.core.types import ChatState, EntityType, Surrogate
from cleaner.native import rust


class Hit:
    """Найденная замена; повторяет нужную часть интерфейса re.Match."""

    __slots__ = ("_start", "_end", "key", "string")

    def __init__(self, start: int, end: int, key: str, string: str):
        self._start, self._end, self.key, self.string = start, end, key, string

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def span(self) -> tuple[int, int]:
        return self._start, self._end

    def group(self) -> str:
        return self.string[self._start:self._end]


class _Tables:
    """Таблицы поиска замен одной таблицы чата; table — её копия. После сборки не меняются — общие для потоков."""

    __slots__ = ("table", "native")

    def __init__(self, table: dict[str, Surrogate]):
        self.table = table
        self.native = rust.Surrogates([
            (key, s.kind, len(s.original or "") <= hostmap.MAX_NAME) for key, s in table.items()
        ])
        return


# Таблицы последней таблицы замен каждого чата (не больше _TABLES чатов): на 20 000 сущностях сборка стоила 10–20 мс, а
# запрос шлюза ищет замены в каждой очистке, в обеих проверках утечек и в восстановлении ответа. Берутся, только если
# таблица замен равна той, из копии которой они собраны.
_TABLES = 8
_tables: OrderedDict[str, _Tables] = OrderedDict()
_tables_lock = threading.Lock()
_generation = 0


def forget_chat(chat_id: str) -> None:
    global _generation
    with _tables_lock:
        _tables.pop(chat_id, None)
        _generation += 1


def _tables_of(state: ChatState) -> _Tables:
    from cleaner.core.cache import lease_of

    lease = lease_of(state)
    with _tables_lock:
        cached = _tables.get(state.chat_id) if lease.active else None
        generation = _generation
        if cached is not None and cached.table == state.surrogates:
            _tables.move_to_end(state.chat_id)
            return cached
    built = _Tables(dict(state.surrogates))
    with _tables_lock:
        if generation != _generation or not lease.active:
            from cleaner.core.cache import clear_strings
            clear_strings()
            return built
        _tables[state.chat_id] = built
        _tables.move_to_end(state.chat_id)
        while len(_tables) > _TABLES:
            _tables.popitem(last=False)
    return built


class Finder:
    """Ищет замены чата. loose=True узнаёт и свои замены в другом виде записи: SID с RID,
    MAC с другими разделителями — так повторная вставка не создаёт новых сущностей (FR-5.9)."""

    def __init__(self, state: ChatState, loose: bool = False):
        tables = _tables_of(state)
        self.table = tables.table
        self.loose = loose
        self.native = tables.native
        return

    def finditer(self, text: str) -> list[Hit]:
        if not self.table:
            return []
        return [Hit(start, end, key, text) for start, end, key in self.native.find(text, self.loose)]


def owners(state: ChatState, key: str) -> list[str]:
    """Сущности замены: у имени узла, составленного из замен частей, — и сущности частей (как их разбирает
    restore._parts): политика любой части держит имя целиком (5.10), а сущность имени — та, что была строже при выдаче."""
    table = state.surrogates
    surrogate = table[key]
    ids = [surrogate.entity_id]
    if surrogate.kind == "host" and "." in key:
        ids.extend(table[part].entity_id for part, _ in rust.host_parts(table, key, None) if part is not None)
        return list(dict.fromkeys(ids))
    return list(dict.fromkeys(ids))


def held_keys(state: ChatState, written: str, finder: Finder) -> list[str]:
    """Ключи замены с учётом её написания и восстановления сети без префикса."""
    keys = [written] if written in state.surrogates else [hit.key for hit in finder.finditer(written)]
    aliases = []
    for key in keys:
        surrogate = state.surrogates[key]
        bare, slash, _ = key.partition("/")
        if slash and surrogate.kind in ("ip", "ip6"):
            alias = state.surrogates.get(bare)
            if alias and alias.entity_id == surrogate.entity_id:
                aliases.append(bare)
    return keys + aliases


def held_types(state: ChatState) -> dict[str, tuple[EntityType, ...] | None]:
    """Канонические ключи политик, в том числе у чатов со старой записью замен."""
    held = state.surrogate_held
    if all(key in state.surrogates for key in held):
        return held
    normalized = {key: types for key, types in held.items() if key in state.surrogates}
    finder = Finder(state, loose=True)
    for written, types in held.items():
        if written in state.surrogates:
            continue
        for key in held_keys(state, written, finder):
            old = normalized.get(key, ())
            normalized[key] = None if types is None or old is None else tuple(dict.fromkeys((*old, *types)))
    return normalized


def find(state: ChatState, text: str) -> list[tuple[int, int]]:
    """Где в тексте стоят замены этого чата, в том числе в другом виде записи."""
    return [hit.span() for hit in Finder(state, loose=True).finditer(text)]
