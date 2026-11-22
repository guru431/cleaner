"""Проверенный публичный адрес провайдера, который прислал клиент (ключ client, X-Cleaner-Upstream). Адрес вводит
пользователь Studio, поэтому — защита от SSRF: только https без логина в адресе, все адреса имени (и IP в адресе) —
публичные (ipaddress.is_global), соединение — именно с проверенным адресом (forward: SNI и Host — имя), так что подмена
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


def _public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:                  # адрес с зоной (fe80::1%eth0) и прочее нераспознанное
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def host_name(url: str) -> str:
    """Имя узла адреса так же, как его разрешит public_target (IDNA, нижний регистр), — для watch.request_scope до
    проверки; неразборчивый адрес — пустая строка (проверка его отвергнет)."""
    try:
        return httpx.URL(url).raw_host.decode("ascii").lower()
    except (httpx.InvalidURL, UnicodeError, TypeError):
        return ""


def public_target(url: str, resolve: Callable[..., list] | None = None) -> Target:
    """ValueError с причиной (без самого адреса). resolve — getaddrinfo; по умолчанию socket.getaddrinfo в момент
    вызова: в службе это обёртка сторожа, которая запоминает ответ для соединения с выбранным адресом."""
    check_url(url)
    try:
        parsed = httpx.URL(url)
        port = parsed.port or 443
        host = parsed.raw_host.decode("ascii").lower()
    except (httpx.InvalidURL, UnicodeError):
        raise ValueError("нужен адрес вида https://узел/путь") from None
    if parsed.scheme != "https":
        raise ValueError("адрес провайдера — только https://")
    if not host:
        raise ValueError("нужен адрес вида https://узел/путь")
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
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
