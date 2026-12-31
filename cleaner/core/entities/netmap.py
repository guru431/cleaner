"""Подмены IP-адресов с сохранением структуры сети."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from cleaner.core.types import ChatState
from cleaner.native import rust

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
# CPython 3.12 and 3.14 format IPv4-mapped addresses differently.
MAPPED_DOTTED = "." in str(ipaddress.IPv6Address("::ffff:192.0.2.1"))

_KEEP_V4 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
        "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    )
)
_PRIVATE_V4 = tuple(
    (ipaddress.ip_network(net), bits)
    for net, bits in (("10.0.0.0/8", 8), ("172.16.0.0/12", 12), ("192.168.0.0/16", 16), ("100.64.0.0/10", 10))
)
_DOC_V4 = ("203.0.113.", "198.51.100.", "192.0.2.")
_KEEP_V6 = tuple(ipaddress.ip_network(net) for net in ("::/127", "ff00::/8", "2001:db8::/32"))
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")


def unpadded(address: str) -> str:
    """«010.001.002.005» из таблиц и выгрузок — это 10.1.2.5: ipaddress нулей впереди не принимает.
    Только если все четыре числа дополнены до трёх цифр: «01.02.03.04» — скорее номер, чем адрес."""
    return rust.unpadded(address)


def parse(token: str) -> tuple[Address, int | None]:
    """Адрес и длина префикса (если указана). ValueError, если токен — не адрес.

    Запись с нулями впереди читается как обычная (unpadded): у неё та же сущность и та же подмена,
    а восстанавливается обычная запись адреса. «\\.» и «\\\\.» — точка: адрес в регулярном выражении («^10\\.1\\.2\\.5$»)."""
    v6, number, prefix = rust.parse_ip(token)
    return (ipaddress.IPv6Address if v6 else ipaddress.IPv4Address)(number), prefix


def canonical_forms(token: str) -> set[str]:
    """Записи адреса в каноническом виде, как их выдаёт подмена: сам адрес и, с длиной префикса, ещё и сеть —
    «2001:0db8:0001::0001» — это 2001:db8:1::1, «203.0.113.1/24» — и 203.0.113.1/24, и 203.0.113.1. Сравнение по ним
    не зависит от записи. Не адрес — пустое множество."""
    key = canonical_key(token)
    if key is None:
        return set()
    return {key.partition("/")[0], key} if "/" in key else {key}


_KEYS: dict[str, str | None] = {}
_KEYS_MAX = 1 << 16


def canonical_key(token: str) -> str | None:
    """Каноническая запись адреса или, с длиной префикса, сети; не адрес — None. Чистая функция строки, и ответы
    запоминаются (не больше _KEYS_MAX, затем память очищается): проверка утечек разбирает тысячи адресов чата. Словарь
    строк сборщик мусора не обходит."""
    try:
        return _KEYS[token]
    except KeyError:
        pass
    key = rust.ip_text(token, False, MAPPED_DOTTED)
    if len(_KEYS) >= _KEYS_MAX:
        _KEYS.clear()
    _KEYS[token] = key
    return key


def addresses(values: Iterable[str]) -> set[str]:
    """Канонические записи всех адресов среди values (список «никогда не скрывать», правила «открыть»)."""
    return rust.ip_addresses(list(values), MAPPED_DOTTED)


def is_maskable(ip: Address) -> bool:
    return rust.ip_info(ip.version == 6, int(ip))[0]


def private_bits(ip: Address) -> int | None:
    return rust.ip_info(ip.version == 6, int(ip))[1]


def shares_range(ip: Address) -> bool:
    """Выдаётся ли подмена адреса из того же диапазона, где живут настоящие адреса: частный IPv4 переставляется в своём
    диапазоне (6.2), локальный адрес канала IPv6 получает номер в fe80::/10 (6.3). Такая подмена может совпасть с
    настоящим адресом другого узла; подмены публичных адресов и остальных IPv6 — из документационных диапазонов."""
    return rust.ip_info(ip.version == 6, int(ip))[2]


def map_private(addr: int, fixed_bits: int, key: bytes) -> int:
    """Перестановка с сохранением префиксов: первые fixed_bits и последний октет не меняются."""
    return rust.map_private(addr, fixed_bits, key, False)


def unmap_private(fake: int, fixed_bits: int, key: bytes) -> int:
    return rust.map_private(fake, fixed_bits, key, True)


def fake_ip(token: str, state: ChatState) -> str | None:
    """Подмена для адреса или записи «сеть/префикс». None — выдать подмену нельзя, нужна метка."""
    return rust.fake_ip(token, state.net_key, state.counters, state.net6)
