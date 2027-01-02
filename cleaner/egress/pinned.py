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


upstream_address = rust.upstream_address


def public_target(url: str, resolve: Callable[..., list] | None = None) -> Target:
    """ValueError с причиной (без самого адреса). resolve — getaddrinfo; по умолчанию socket.getaddrinfo в момент
    вызова: в службе это обёртка сторожа, которая запоминает ответ для соединения с выбранным адресом."""
    return rust.agent_public_target(url, resolve or socket.getaddrinfo, socket.SOCK_STREAM, Target)
