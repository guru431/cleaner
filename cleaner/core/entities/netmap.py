"""Подмены IP-адресов с сохранением структуры сети."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
from collections.abc import Iterable

from cleaner.core.entities import hostmap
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
    if rust is not None:
        return rust.unpadded(address)
    octets = address.split(".")
    if len(octets) == 4 and all(len(octet) == 3 and octet.isdecimal() for octet in octets):
        return ".".join(str(int(octet)) for octet in octets)
    return address


def parse(token: str) -> tuple[Address, int | None]:
    """Адрес и длина префикса (если указана). ValueError, если токен — не адрес.

    Запись с нулями впереди читается как обычная (unpadded): у неё та же сущность и та же подмена,
    а восстанавливается обычная запись адреса. «\\.» и «\\\\.» — точка: адрес в регулярном выражении («^10\\.1\\.2\\.5$»)."""
    if rust is not None:
        v6, number, prefix = rust.parse_ip(token)
        return (ipaddress.IPv6Address if v6 else ipaddress.IPv4Address)(number), prefix
    address, _, prefix = hostmap.dotted(token).partition("/")
    if " " in address or "\t" in address:
        address = ".".join(part.strip(" \t") for part in address.split("."))
    if address.startswith(("0x", "0X")) and address.count(".") == 3:
        address = ".".join(str(int(part, 16)) for part in address.split("."))
    elif 8 <= len(address) <= 10 and address.isdecimal():
        address = str(ipaddress.IPv4Address(int(address)))
    return ipaddress.ip_address(unpadded(address.split("%")[0])), (int(prefix) if prefix else None)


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
    if rust is not None:
        key = rust.ip_text(token, False, MAPPED_DOTTED)
    else:
        try:
            ip, prefix = parse(token)
            key = str(ip) if prefix is None else f"{ip}/{prefix}"
        except ValueError:
            key = None
    if len(_KEYS) >= _KEYS_MAX:
        _KEYS.clear()
    _KEYS[token] = key
    return key


def addresses(values: Iterable[str]) -> set[str]:
    """Канонические записи всех адресов среди values (список «никогда не скрывать», правила «открыть»)."""
    if rust is not None:
        return rust.ip_addresses(list(values), MAPPED_DOTTED)
    return {form for value in values for form in canonical_forms(value)}


def is_maskable(ip: Address) -> bool:
    if rust is not None:
        return rust.ip_info(ip.version == 6, int(ip))[0]
    keep = _KEEP_V4 if ip.version == 4 else _KEEP_V6
    return not any(ip in net for net in keep)


def private_bits(ip: Address) -> int | None:
    if rust is not None:
        return rust.ip_info(ip.version == 6, int(ip))[1]
    if ip.version != 4:
        return None
    for net, bits in _PRIVATE_V4:
        if ip in net:
            return bits
    return None


def shares_range(ip: Address) -> bool:
    """Выдаётся ли подмена адреса из того же диапазона, где живут настоящие адреса: частный IPv4 переставляется в своём
    диапазоне (6.2), локальный адрес канала IPv6 получает номер в fe80::/10 (6.3). Такая подмена может совпасть с
    настоящим адресом другого узла; подмены публичных адресов и остальных IPv6 — из документационных диапазонов."""
    if rust is not None:
        return rust.ip_info(ip.version == 6, int(ip))[2]
    return private_bits(ip) is not None or ip in _LINK_LOCAL_V6


def _flip(key: bytes, position: int, prefix: int) -> int:
    message = bytes([position]) + prefix.to_bytes(4, "big")
    return hmac.new(key, message, hashlib.sha256).digest()[0] & 1


def map_private(addr: int, fixed_bits: int, key: bytes) -> int:
    """Перестановка с сохранением префиксов: первые fixed_bits и последний октет не меняются."""
    if rust is not None:
        return rust.map_private(addr, fixed_bits, key, False)
    out = addr & (((1 << fixed_bits) - 1) << (32 - fixed_bits))
    for i in range(fixed_bits, 24):
        bit = (addr >> (31 - i)) & 1
        out |= (bit ^ _flip(key, i, addr >> (32 - i))) << (31 - i)
    return out | (addr & 0xFF)


def unmap_private(fake: int, fixed_bits: int, key: bytes) -> int:
    if rust is not None:
        return rust.map_private(fake, fixed_bits, key, True)
    orig = fake & (((1 << fixed_bits) - 1) << (32 - fixed_bits))
    for i in range(fixed_bits, 24):
        bit = (fake >> (31 - i)) & 1
        orig |= (bit ^ _flip(key, i, orig >> (32 - i))) << (31 - i)
    return orig | (fake & 0xFF)


def _fake_public(state: ChatState) -> str | None:
    number = state.counters.get("ip_public", 0) + 1
    if number > 254 * len(_DOC_V4):
        return None
    state.counters["ip_public"] = number
    return _DOC_V4[(number - 1) // 254] + str((number - 1) % 254 + 1)


def _fake_v6(ip: ipaddress.IPv6Address, state: ChatState) -> str | None:
    host = state.counters.get("ip6_host", 0) + 1
    if host >= 1 << 64:
        return None
    if ip in _LINK_LOCAL_V6:
        state.counters["ip6_host"] = host
        return str(ipaddress.IPv6Address((0xFE80 << 112) | host))
    subnet = format(int(ip) >> 64, "x")
    number = state.net6.get(subnet, len(state.net6) + 1)
    if number > 0xFFFF:
        return None
    state.net6[subnet] = number
    state.counters["ip6_host"] = host
    return str(ipaddress.IPv6Address((0x20010DB8 << 96) | (number << 80) | host))


def fake_ip(token: str, state: ChatState) -> str | None:
    """Подмена для адреса или записи «сеть/префикс». None — выдать подмену нельзя, нужна метка."""
    if rust is not None:
        return rust.fake_ip(token, state.net_key, state.counters, state.net6)
    ip, prefix = parse(token)
    bits = private_bits(ip)
    if bits is None:
        # IPv6 и публичный IPv4 — адрес по порядку, у сети — с её длиной префикса (6.3). Номер узла не обнуляется: все
        # публичные сети /24 стали бы одной 203.0.113.0/24, а подмена, занятая текстом, при повторе не сменилась бы.
        fake = _fake_v6(ip, state) if ip.version == 6 else _fake_public(state)
        return fake if fake is None or prefix is None else f"{fake}/{prefix}"
    fake = map_private(int(ip), bits, state.net_key)
    if prefix is None:
        return str(ipaddress.IPv4Address(fake))
    host = (1 << (32 - prefix)) - 1
    if int(ip) & host == 0:
        # Адрес сети остаётся адресом сети. Только он: адрес узла «10.1.2.5/16» с обнулёнными битами стал бы подменой
        # сети «10.1.0.0/16», и один из двух оригиналов восстанавливался бы другим (раздел 6.2).
        fake &= ~host & 0xFFFFFFFF
    return f"{ipaddress.IPv4Address(fake)}/{prefix}"
