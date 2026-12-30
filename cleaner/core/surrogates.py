"""Поиск выданных замен в тексте.

Кандидаты находятся несколькими шаблонами по виду (метка, адрес, MAC, SID, имя через точку)
и сверяются с таблицей замен словарём — время не зависит от размера таблицы.
"""
from __future__ import annotations

import ipaddress
import re
import threading
from collections import OrderedDict

from cleaner.core.entities import hostmap, macsid
from cleaner.core.types import ChatState, EntityType, Surrogate
from cleaner.native import rust

_LABEL = re.compile(r"<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\]")
# Адрес через «\.» или «\\.» (регулярное выражение, в том числе в строке JSON) — та же подмена: восстановление пишет
# оригинал с тем же разделителем.
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(\\{0,2}\.)\d{1,3}\1\d{1,3}\1\d{1,3}(?:/\d{1,2})?(?!\w|\\{0,2}\.\d)")
# Как в слое 3: адрес может стоять сразу за подписью («Source:2001:db8:1::1»), подпись в замену не входит.
_IPV6 = re.compile(
    r"(?<![\w:.])(?:(?=\w*[^\W\dA-Fa-f])\w+:|\w{5,}:)?"
    r"(?P<addr>(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?P<prefix>/[0-9]{1,3})?(?![\w:])"
)
_SID = re.compile(r"(?<![\w-])(?P<prefix>S-1-5-21-\d+-\d+-\d+)(?:-\d+)?(?![\w-])")
# Часть имени бывает меткой: части, которой пользователь дал другой тип, выдана метка (<TERM_1>.domain-1.example).
# Имя начинается и после «%40» — «@» адреса в ссылке и журнале веб-сервера («?email=ivanov%40domain-1.example»), но не
# внутри «%XX»: «40domain-1» — не часть имени.
_PART = rf"(?:[\w-]+|{_LABEL.pattern})"
_NAME = re.compile(rf"(?:(?<![\w%-])|(?<=%40)){_PART}(?:\.{_PART})*(?![\w-])")
# Имя в регулярном выражении, шаблоне grep, настройке nginx — части через «\.» («^host-1\.domain-1\.example$»). Ищется
# отдельно, только с этим разделителем: восстановление пишет оригинал с ним же, а цепочки через точку — как раньше.
_ESCAPED_NAME = re.compile(rf"(?<![\w-]){_PART}(?:\\\.{_PART})+(?![\w-])")
# Перед ней бывает граница слова выражения («\bhost-1\.domain-1\.example\b»): «b» — не часть имени (слой 3, _BOUNDED).
_BOUNDED_NAME = re.compile(rf"(?<=\\b)(?<!\\\\b){_PART}(?:\\\.{_PART})+(?![\w-])")
# То же выражение внутри строки JSON, Java, C#: «\\.» и «\\b» («"^host-1\\.domain-1\\.example$"», hostmap.dotted).
_DOUBLE_NAME = re.compile(rf"(?<![\w-]){_PART}(?:\\\\\.{_PART})+(?![\w-])")
_DOUBLE_BOUNDED_NAME = re.compile(rf"(?<=\\\\b)(?<!\\\\\\b){_PART}(?:\\\\\.{_PART})+(?![\w-])")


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

    __slots__ = ("table", "hosts", "macs", "macs_by_digits", "kinds", "native")

    def __init__(self, table: dict[str, Surrogate]):
        self.table = table
        if rust is not None:
            self.native = rust.Surrogates([
                (key, s.kind, len(s.original or "") <= hostmap.MAX_NAME) for key, s in table.items()
            ])
            return
        # Имена узлов — деревом частей в нижнем регистре; None — замена, которой кончается цепочка. Имя длиннее 253
        # знаков чаты, сохранённые до 15.10.2026, хранят целиком: оно находится по своим частям (6.4), а в дереве
        # было бы глубиной в тысячи частей, и проход с каждой части текста шёл бы на всю эту глубину.
        self.hosts: dict[str | None, dict | str] = {}
        self.macs: dict[str, str] = {}
        self.macs_by_digits: dict[str, str] = {}
        self.kinds = set()
        for key, surrogate in table.items():
            self.kinds.add(surrogate.kind)
            if surrogate.kind == "host" and len(surrogate.original or "") <= hostmap.MAX_NAME:
                node = self.hosts
                for part in key.lower().split("."):
                    node = node.setdefault(part, {})
                node[None] = key
            elif surrogate.kind == "mac":
                self.macs[key.lower()] = key
                self.macs_by_digits.setdefault(macsid.mac_key(key), key)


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
        if rust is not None:
            self.native = tables.native
            return
        self.kinds = tables.kinds
        self.hosts = tables.hosts
        self.macs = tables.macs
        self.macs_by_digits = tables.macs_by_digits

    def finditer(self, text: str) -> list[Hit]:
        if not self.table:
            return []
        if rust is not None:
            return [Hit(start, end, key, text) for start, end, key in self.native.find(text, self.loose)]
        hits = self._labels(text) if "_" in text else []
        if "ip" in self.kinds and "." in text:
            hits.extend(self._ipv4(text))
        if "ip6" in self.kinds and ":" in text:
            hits.extend(self._ipv6(text))
        if self.macs:
            hits.extend(self._macs(text))
        if "sid" in self.kinds:
            hits.extend(self._sids(text))
        hits.extend(self._names(text))
        hits.sort(key=lambda hit: (hit.start(), hit.start() - hit.end()))
        kept: list[Hit] = []
        for hit in hits:
            if not kept or hit.start() >= kept[-1].end():
                kept.append(hit)
        return kept

    def _of_kind(self, key: str, *kinds: str) -> bool:
        surrogate = self.table.get(key)
        return surrogate is not None and surrogate.kind in kinds

    def _labels(self, text: str) -> list[Hit]:
        return [Hit(m.start(), m.end(), m.group(), text) for m in _LABEL.finditer(text) if m.group() in self.table]

    def _ipv4(self, text: str) -> list[Hit]:
        hits = []
        for m in _IPV4.finditer(text):
            written = m.group().split("/")[0]
            token, address = hostmap.dotted(m.group()), hostmap.dotted(written)
            if self._of_kind(token, "ip"):
                hits.append(Hit(m.start(), m.end(), token, text))
            elif self._of_kind(address, "ip"):
                hits.append(Hit(m.start(), m.start() + len(written), address, text))
        return hits

    def _ipv6(self, text: str) -> list[Hit]:
        hits = []
        previous = key = None
        for m in _IPV6.finditer(text):
            token = m.group("addr")
            if token.endswith(":") and not token.endswith("::"):
                token = token[:-1]
            if token != previous:
                previous = token
                try:
                    key = str(ipaddress.IPv6Address(token))
                except ValueError:
                    key = None
            if key is None:
                continue
            prefix = m.group("prefix")
            network = f"{key}{prefix}" if prefix else key
            if prefix and self._of_kind(network, "ip6"):
                hits.append(Hit(m.start("addr"), m.end(), network, text))
            elif self._of_kind(key, "ip6"):
                hits.append(Hit(m.start("addr"), m.start("addr") + len(token), key, text))
        return hits

    def _macs(self, text: str) -> list[Hit]:
        hits = []
        for m in macsid.MAC.finditer(text):
            key = self.macs.get(m.group().lower())
            if key is None and self.loose:
                key = self.macs_by_digits.get(macsid.mac_key(m.group()))
            if key is not None:
                hits.append(Hit(m.start(), m.end(), key, text))
        return hits

    def _sids(self, text: str) -> list[Hit]:
        hits = []
        for m in _SID.finditer(text):
            prefix = m.group("prefix")
            if self._of_kind(prefix, "sid"):
                end = m.end() if self.loose else m.end("prefix")      # при восстановлении RID остаётся
                hits.append(Hit(m.start(), end, prefix, text))
        return hits

    def _names(self, text: str) -> list[Hit]:
        """Имена узлов: самые длинные цепочки частей через точку (или через «\\.»), которые есть в таблице. Цепочка
        проходится по дереву частей, пока она — начало какой-нибудь замены: перебор всех цепочек до длины самой длинной
        замены был бы кубическим на длинной цепочке («a.a.a…»), если в таблице есть имя из тысяч частей."""
        if not self.hosts:
            return []
        hits = []
        patterns = [(_NAME, ".")]
        if "\\." in text:
            patterns.append((_ESCAPED_NAME, "\\."))
            if "\\\\." in text:
                patterns.append((_DOUBLE_NAME, "\\\\."))
        if "\\b" in text:
            patterns.append((_BOUNDED_NAME, "\\."))
            if "\\\\b" in text:
                patterns.append((_DOUBLE_BOUNDED_NAME, "\\\\."))
        for pattern, separator in patterns:
            for m in pattern.finditer(text):
                parts = m.group().split(separator)
                if len(parts) == 1:
                    node = self.hosts.get(parts[0].lower())
                    if node and None in node:
                        hits.append(Hit(m.start(), m.end(), node[None], text))
                    continue
                offsets = [m.start()]
                for part in parts:
                    offsets.append(offsets[-1] + len(part) + len(separator))
                lowered = [part.lower() for part in parts]      # «İ» в нижнем регистре длиннее: позиции — по тексту
                first = 0
                while first < len(parts):
                    node, last, found = self.hosts, first, None
                    while last < len(parts) and (node := node.get(lowered[last])) is not None:
                        last += 1
                        if None in node:
                            found = last, node[None]
                    if found:
                        hits.append(Hit(offsets[first], offsets[found[0]] - len(separator), found[1], text))
                        first = found[0]
                    else:
                        first += 1
        return hits


def owners(state: ChatState, key: str) -> list[str]:
    """Сущности замены: у имени узла, составленного из замен частей, — и сущности частей (как их разбирает
    restore._parts): политика любой части держит имя целиком (5.10), а сущность имени — та, что была строже при выдаче."""
    table = state.surrogates
    surrogate = table[key]
    ids = [surrogate.entity_id]
    if surrogate.kind == "host" and "." in key:
        if rust is not None:
            ids.extend(table[part].entity_id for part, _ in rust.host_parts(table, key, None) if part is not None)
            return list(dict.fromkeys(ids))
        fakes = key.split(".")
        left = max(0, len(fakes) - (1 if _LABEL.fullmatch(fakes[-1]) else 2))      # части слева от домена
        for fake in [*fakes[:left], ".".join(fakes[left:])]:
            part = table.get(fake) or table.get(fake.lower())      # метка части — в своём регистре, подмена — в нижнем
            if part is not None:
                ids.append(part.entity_id)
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
