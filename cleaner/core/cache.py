"""Вытеснение производных оригиналов при удалении чата. Таблицы без владельца очищаются целиком."""
from cleaner.core import leakcheck, surrogates
from cleaner.core.detect import dictionary
from cleaner.core.entities import hostmap, labels, names, netmap
from cleaner.native import rust

_leases = rust.ChatLeases()
lease_of = _leases.lease_of


def invalidate_chat(chat_id: str) -> None:
    """Все ещё живые состояния и их снимки после удаления больше не заполняют кэши. Оригиналов и списка удалённых
    чатов здесь нет: слабая ссылка исчезает, когда заканчивается работа с последним состоянием."""
    _leases.revoke(chat_id)
    forget_chat(chat_id)


def forget_chat(chat_id: str) -> None:
    """Глобальный кэш словаря содержит также известные значения чата, строковые кэши — их нормализацию.
    Владельцев у этих записей нет, поэтому удаление чата требует очистить их целиком."""
    leakcheck.forget_chat(chat_id)
    surrogates.forget_chat(chat_id)
    dictionary.clear_cache()
    clear_strings()


def clear_strings() -> None:
    """В том числе записи, которые успели нормализовать во время удаления, но уже не будут сохранять таблицей."""
    netmap._KEYS.clear()
    hostmap._known_suffix.cache_clear()
    labels._domain_name.cache_clear()
    for function in (names._word, names._kind, names.part_of_speech, names.animate):
        function.cache_clear()
