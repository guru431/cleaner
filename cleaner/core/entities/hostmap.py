"""Разбор доменных имён."""
from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

import tldextract

from cleaner.native import rust

_SUFFIXES = Path(__file__).resolve().parents[2] / "data" / "internal_suffixes.txt"
# Встроенный список внутренних суффиксов (FR-10.5); дополнения администратора — set_extra_suffixes.
INTERNAL_SUFFIXES = rust.internal_suffixes(_SUFFIXES.read_text(encoding="utf-8"))
# Предел имени DNS. Имя длиннее целиком не записывается (resolve) и в деревья поиска не берётся (surrogates, restore).
MAX_NAME = 253
# Точка в регулярном выражении: «\.» («^srv01\.contoso\.ru$») и «\\.» — то же выражение внутри строки JSON, Java, C#
# («"^srv01\\.contoso\\.ru$"»). Три обратные косые и больше точку не экранируют: в выражении это обратная косая и знак.
_ESCAPED_DOT = re.compile(r"(?<!\\)\\{1,2}\.")


dotted = rust.dotted
separator = rust.separator
code_like = rust.code_like
mirror_case = rust.mirror_case

extra_suffixes: tuple[str, ...] = ()
_suffix_snapshot: ContextVar[tuple[str, ...] | None] = ContextVar("suffix_snapshot", default=None)
# Список вместе с частным разделом — суффиксы, под которыми имена выбирают арендаторы («blob.core.windows.net»).
_private = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def normalize_suffixes(values: tuple[str, ...]) -> tuple[str, ...]:
    return rust.normalize_suffixes(values, INTERNAL_SUFFIXES)


active_suffixes = rust.active_suffixes
set_extra_suffixes = rust.set_extra_suffixes
private_suffix = rust.private_suffix
has_known_suffix = rust.has_known_suffix
# Если суффикс неизвестен, split_name оставляет домен пустым, parts берёт две последние части.
split_name = rust.split_host_name
parts = rust.host_components


@contextmanager
def using_suffixes(snapshot: tuple[str, ...]):
    """Замер и оценка правок распознают домены по тому же снимку, который попадает в отпечаток."""
    token = _suffix_snapshot.set(snapshot)
    try:
        yield
    finally:
        _suffix_snapshot.reset(token)


@lru_cache(maxsize=8)
def _extract_for(values: tuple[str, ...]) -> tldextract.TLDExtract:
    # Только встроенная копия списка публичных суффиксов: библиотека не ходит в сеть.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, extra_suffixes=INTERNAL_SUFFIXES + values)


def _domain_size(name: str, values: tuple[str, ...]) -> int:
    """Число частей регистрируемого домена, 0 для имени с неизвестным суффиксом."""
    return rust.domain_size(name, _extract_for(values))


_known_suffix = lru_cache(maxsize=65536)(_domain_size)
