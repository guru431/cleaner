"""Проверенный публичный адрес провайдера, который прислал клиент (ключ client, X-Cleaner-Upstream). Адрес вводит
пользователь Studio, поэтому — защита от SSRF: только https без логина в адресе, все адреса имени (и IP в адресе) —
публичные одноадресные, соединение — именно с проверенным адресом (forward: SNI и Host — имя), так что подмена
DNS между проверкой и запросом не помогает. Проверка — перед каждым запросом, внутри watch.request_scope: DNS-запрос
имени сторож пускает только там."""
from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from cleaner.egress.cloud import check_url


@dataclass(frozen=True)
class Target:
    """url — адрес как прислан; host — имя (IDNA, нижний регистр) или IP; address — проверенный IP соединения."""
    url: str
    host: str
    port: int
    address: str


# IPv6 со вложенным IPv4 в младших 32 битах: NAT64 (RFC 6052) и IPv4-translated (RFC 2765) — вложенный проверяется как IPv4.
_EMBEDDED = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("::ffff:0:0:0/96"))
# Отказ целиком: NAT64 локального назначения (RFC 8215, место IPv4 зависит от сети), IPv4-compatible, site-local.
_NOT_PUBLIC = (ipaddress.ip_network("64:ff9b:1::/48"), ipaddress.ip_network("::/96"), ipaddress.ip_network("fec0::/10"))


def _public(address: str) -> bool:
    """Публичный одноадресный IP. У IPv6 проверяются вложенные IPv4 (::ffff:, NAT64, 6to4, Teredo): is_global считает
    64:ff9b::7f00:1 (петля через NAT64), ::a00:5 и fec0::1 публичными."""
    def public_unicast(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return ip.is_global and not ip.is_multicast

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:                  # адрес с зоной (fe80::1%eth0) и прочее нераспознанное
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return public_unicast(ip.ipv4_mapped)
        if any(ip in network for network in _NOT_PUBLIC):
            return False
        inner = [ip.sixtofour, *(ip.teredo or ())]
        if any(ip in network for network in _EMBEDDED):
            inner.append(ipaddress.IPv4Address(int(ip) & 0xFFFF_FFFF))
        if not all(public_unicast(embedded) for embedded in inner if embedded is not None):
            return False
    return public_unicast(ip)


def host_name(url: str) -> str:
    """Имя узла адреса так же, как его разрешит public_target (IDNA, нижний регистр), — для watch.request_scope до
    проверки; неразборчивый адрес — пустая строка (проверка его отвергнет)."""
    try:
        return httpx.URL(url).raw_host.decode("ascii").lower()
    except (httpx.InvalidURL, UnicodeError, TypeError):
        return ""


def upstream_address(url: str) -> tuple[str, int]:
    """Разобрать адрес без DNS и отвергнуть непубличный IP, указанный вместо имени."""
    check_url(url)
    try:
        parsed = httpx.URL(url)
        port = 443 if parsed.port is None else parsed.port
        host = parsed.raw_host.decode("ascii").lower()
    except (httpx.InvalidURL, UnicodeError):
        raise ValueError("нужен адрес вида https://узел/путь") from None
    if parsed.scheme != "https":
        raise ValueError("адрес провайдера — только https://")
    if not host or not 1 <= port <= 65535 or parsed.query or parsed.fragment:
        raise ValueError("нужен адрес вида https://узел/путь")
    if _literal_ip(host) and not _public(host):
        raise ValueError("адрес провайдера — не публичный")
    return host, port


def _literal_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def public_target(url: str, resolve: Callable[..., list] | None = None) -> Target:
    """ValueError с причиной (без самого адреса). resolve — getaddrinfo; по умолчанию socket.getaddrinfo в момент
    вызова: в службе это обёртка сторожа, которая запоминает ответ для соединения с выбранным адресом."""
    host, port = upstream_address(url)
    if _literal_ip(host):
        addresses = [host]
    else:
        try:
            infos = (resolve or socket.getaddrinfo)(host, port, type=socket.SOCK_STREAM)
        except OSError:
            raise ValueError("имя провайдера не разрешилось") from None
        addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
        if not addresses:
            raise ValueError("имя провайдера не разрешилось")
    if not all(map(_public, addresses)):
        raise ValueError("адрес провайдера — не публичный")
    return Target(url, host, port, addresses[0])
