"""Проверенный публичный адрес провайдера, который прислал клиент (ключ client, X-Cleaner-Upstream). Адрес вводит
пользователь Studio, поэтому — защита от SSRF: только https без логина в адресе, все адреса имени (и IP в адресе) —
публичные одноадресные, соединение — именно с проверенным адресом (forward: SNI и Host — имя), так что подмена
DNS между проверкой и запросом не помогает. Проверка — перед каждым запросом, внутри watch.request_scope: DNS-запрос
имени сторож пускает только там."""
from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from cleaner.egress.cloud import check_url
from cleaner.native import rust


@dataclass(frozen=True)
class Target:
    """url — адрес как прислан; host — имя (IDNA, нижний регистр) или IP; address — проверенный IP соединения."""
    url: str
    host: str
    port: int
    address: str


def host_name(url: str) -> str:
    """Имя узла адреса так же, как его разрешит public_target (IDNA, нижний регистр), — для watch.request_scope до
    проверки; неразборчивый адрес — пустая строка (проверка его отвергнет)."""
    try:
        return rust.agent_raw_host(httpx.URL(url))
    except (httpx.InvalidURL, UnicodeError, TypeError):
        return ""


def _upstream(url: str) -> tuple[str, int, bool]:
    check_url(url)
    try:
        return rust.agent_target(httpx.URL(url))
    except (httpx.InvalidURL, UnicodeError):
        raise ValueError("нужен адрес вида https://узел/путь") from None


def upstream_address(url: str) -> tuple[str, int]:
    """Разобрать адрес без DNS и отвергнуть непубличный IP, указанный вместо имени."""
    host, port, _ = _upstream(url)
    return host, port


def public_target(url: str, resolve: Callable[..., list] | None = None) -> Target:
    """ValueError с причиной (без самого адреса). resolve — getaddrinfo; по умолчанию socket.getaddrinfo в момент
    вызова: в службе это обёртка сторожа, которая запоминает ответ для соединения с выбранным адресом."""
    host, port, literal = _upstream(url)
    if literal:
        address = host
    else:
        try:
            infos = (resolve or socket.getaddrinfo)(host, port, type=socket.SOCK_STREAM)
        except OSError:
            raise ValueError("имя провайдера не разрешилось") from None
        address = rust.agent_resolved(infos)
    return Target(url, host, port, address)
