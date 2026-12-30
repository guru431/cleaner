"""Подмножество клиентских сетей хоста, разрешённое администратором Cleaner."""
from dataclasses import dataclass, replace
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, collapse_addresses

from cleaner.native import rust
from cleaner.storage.repo import Repository

SETTING = "access.client_networks"


def _ranges(nets):
    return [(int(n.network_address), n.prefixlen) for n in nets]


def _networks(left, right, operation):
    return tuple(IPv4Network(net) for net in rust.client_networks(_ranges(left), _ranges(right), operation))


def _exclude(ranges: tuple[IPv4Network, ...], net: IPv4Network) -> tuple[IPv4Network, ...]:
    if rust is not None:
        return _networks(ranges, (net,), "exclude")
    remaining = []
    for current in ranges:
        if not current.overlaps(net):
            remaining.append(current)
        elif net.subnet_of(current):
            remaining.extend(current.address_exclude(net))
    return tuple(sorted(remaining))


@dataclass(frozen=True)
class NetworkAccess:
    host_ip: str
    pool: tuple[IPv4Network, ...]
    allowed: tuple[IPv4Network, ...]

    @classmethod
    def load(cls, repo: Repository, host_ip: str, clients: str | None):
        stored = repo.setting(SETTING)
        if clients is None and stored is None:
            return None
        if not clients or not clients.strip():
            raise ValueError("Для сетевого доступа нужен список CLIENTS из профиля хоста")
        profile = [IPv4Network(net) for net in clients.split()]
        pool = _networks(profile, (), "union") if rust is not None else tuple(collapse_addresses(profile))
        if stored is None:
            return cls(host_ip, pool, pool)
        # После смены профиля или восстановления базы оставляем только пересечение.
        saved = [IPv4Network(net) for net in stored.split()]
        if rust is not None:
            return cls(host_ip, pool, _networks(saved, pool, "intersection"))
        allowed = (a if a.subnet_of(b) else b for a in saved for b in pool if a.overlaps(b))
        return cls(host_ip, pool, tuple(collapse_addresses(allowed)))

    @property
    def revision(self) -> str:
        return sha256(str((self.pool, self.allowed)).encode()).hexdigest()

    @property
    def blocked(self) -> tuple[IPv4Network, ...]:
        if rust is not None:
            return _networks(self.pool, self.allowed, "exclude")
        ranges = self.pool
        for net in self.allowed:
            ranges = _exclude(ranges, net)
        return ranges

    def permits(self, peer: str) -> bool:
        if rust is not None:
            return rust.client_permitted(peer, self.host_ip, _ranges(self.allowed))
        try:
            ip = IPv4Address(peer)
        except ValueError:
            return False
        # С самого хоста установщик и check-cleaner.sh проверяют HTTPS по адресу службы.
        return ip.is_loopback or peer == self.host_ip or any(ip in net for net in self.allowed)

    def change(self, action: str, value: str, peer: str) -> "NetworkAccess":
        try:
            net = IPv4Network(value.strip())
        except ValueError:
            raise ValueError("Укажите IPv4-адрес или адрес сети с длиной префикса") from None
        if not any(net.subnet_of(parent) for parent in self.pool):
            raise ValueError("Адрес или сеть выходит за пределы CLIENTS хоста")
        if action == "allow":
            allowed = (_networks(self.allowed, (net,), "union") if rust is not None
                       else tuple(collapse_addresses((*self.allowed, net))))
        elif action == "revoke":
            allowed = _exclude(self.allowed, net)
        else:
            raise ValueError("Неизвестное действие")
        if allowed == self.allowed:
            raise ValueError("Это правило уже действует")
        if len(allowed) > 256:
            raise ValueError("Список слишком велик. Объедините адреса в подсети")
        result = replace(self, allowed=allowed)
        if not result.permits(peer):
            raise ValueError("Нельзя закрыть доступ для своего текущего адреса")
        return result
