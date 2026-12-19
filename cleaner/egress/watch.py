"""Сторож выхода в сеть процесса службы (SEC-1, NFR-2). Тест импортов видит только код пакета, а библиотеки моделей
и документов (transformers, huggingface_hub, docling) умеют ходить в сеть сами; учётной записи cleaner экран открывает
любой IPv4:443. Сторож — перехватчик событий аудита Python (sys.addaudithook): ставится только командой serve и
снять его нельзя, поэтому в тестах проверяется сам Watch, а не процесс с ним.

Разрешены петля, сокеты AF_UNIX и узлы из настроек: локальный шлюз, настроенные подключения (и выключенные: их
проверку администратор запускает явно), подписки ключей шлюза. Список берётся из настроек при каждой проверке,
поэтому правка настроек действует сразу. Адрес провайдера, присланный клиентом (ключ client), — только внутри
request_scope и только в потоке этого запроса (решение владельца 2026-11-22): DNS-запрос его имени и соединение с адресом,
проверенным pinned.public_target (pin), — только socket.connect и только на порт 443 (спецификация Studio 6.2 п. 10).

- socket.getaddrinfo: имя, которого нет в списке, — отказ до запроса DNS: само имя тоже уходит наружу, серверу DNS.
  Числовой адрес разрешается без сети (так uvicorn разбирает адрес, который слушает) — его проверит connect.
  Для разрешённого имени сторож сам узнаёт его адреса: событие аудита не видит ответа getaddrinfo, а соединение идёт
  уже по адресу (у httpx с asyncio — и из другого потока). Ответ самому вызывающему запоминает обёртка
  socket.getaddrinfo (Watch.wrap): при балансировке DNS он отличается от ответа сторожу.
- socket.gethostbyname (и gethostbyname_ex — событие у них одно): как getaddrinfo. Имя разрешается в коде C мимо
  обёртки, поэтому его адреса сторож узнаёт своим запросом.
- socket.connect, socket.sendto и socket.sendmsg проверяют узел и порт, записи DNS действуют десять минут.
- socket.gethostbyaddr и socket.getnameinfo: обратный запрос DNS отдаёт адрес серверу DNS, а адрес может прийти из
  документа, — проверка та же, что у connect: петля, адрес из списка или адрес разрешённого имени. Имя в gethostbyaddr
  сначала разрешается — как имя в connect: из списка или отказ. Флагов getnameinfo событие не видит, поэтому и
  числовой ответ без сети (NI_NUMERICHOST) для адреса не из списка — отказ: так служба адреса не разбирает.

Отказ — исключение EgressRefused (OSError: клиенты считают его ошибкой соединения) и событие журнала egress_refused,
одно на вид, порт и модуль-источник. Адрес назначения в журнал не пишется: имя узла может прийти из документа
(ссылка на внешнее изображение в DOCX или HTML, которую попробует загрузить разборщик), а журнал не шифруется и
оригиналов содержать не должен (FR-11.2). Модуль, откуда шёл вызов, и порт — код, а не данные пользователя.
"""
from __future__ import annotations

import ipaddress
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext

_LOOKUPS = frozenset({"socket.getaddrinfo", "socket.gethostbyname"})        # аргументы: имя, (порт, …)
_EVENTS = _LOOKUPS | {"socket.connect", "socket.sendto", "socket.sendmsg", "socket.gethostbyaddr", "socket.getnameinfo"}
# Модули, через которые идёт соединение: источник — первый модуль вне их.
_PLUMBING = (
    "socket", "ssl", "selectors", "asyncio", "concurrent", "threading", "anyio", "httpx", "httpcore", "h11", "h2",
    "urllib", "urllib3", "requests", "http", "cleaner.egress.watch",
)
_KEEP_ADDRESSES = 64                 # адресов одного имени: у сетей доставки их бывает много, но не бесконечно
_KEEP_REPORTS = 256                  # разных отказов в журнал за жизнь процесса


class EgressRefused(ConnectionError):
    """Сторож службы не пустил соединение: адреса нет среди разрешённых."""


def _name(host: object) -> str:
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    return str(host or "").strip().rstrip(".").lower()


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])           # IPv6 с зоной: fe80::1%eth0
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _kind(address: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> str:
    if address is None:
        return "name"
    return "private" if address.is_private else "public"


def _destination(event: str, args: tuple) -> object:
    """Назначение события с адресом: кортеж (узел, порт, …) у connect, sendto и getnameinfo, (узел,) у gethostbyaddr;
    у connect AF_UNIX — путь к файлу сокета."""
    if event == "socket.gethostbyaddr":
        return (args[0],)
    return args[0] if event == "socket.getnameinfo" else args[1]


def _origin() -> str:
    frame = sys._getframe(1)
    while frame is not None:
        module = str(frame.f_globals.get("__name__", ""))
        if module and not any(module == part or module.startswith(part + ".") for part in _PLUMBING):
            return module
        frame = frame.f_back
    return "?"


class Watch:
    """targets — узлы из настроек (имена и адреса), report(kind, port, origin) — запись отказа в журнал,
    resolve — getaddrinfo для адресов разрешённых имён."""

    def __init__(
        self, targets: Callable[[], Iterable[str | tuple[str, int]]], report: Callable[[str, object, str], None],
        resolve: Callable[..., list] = socket.getaddrinfo, *, now: Callable[[], float] = time.monotonic,
    ):
        self._targets = targets
        self._report = report
        self._resolve = resolve
        self._now = now
        self._resolved: dict[str, dict[str, float]] = {}      # имя → адреса в порядке получения (старые — первыми)
        self._reported: set[tuple[str, object, str]] = set()
        self._lock = threading.Lock()
        self._inside = threading.local()
        self._scope = threading.local()                      # name, addresses — запрос с адресом провайдера клиента

    def _hosts(self, port: object = None) -> frozenset[str]:
        return frozenset(_name(t[0] if isinstance(t, tuple) else t) for t in self._targets()
                         if t and (not isinstance(t, tuple) or port is None or t[1] == port))

    def _scoped(self, name: str) -> bool:
        """Имя из request_scope этого потока: его DNS-запрос пускается, адреса ответа — нет (только pin)."""
        return bool(name) and getattr(self._scope, "name", None) == name

    @contextmanager
    def scope(self, name: str) -> Iterator[None]:
        previous = (getattr(self._scope, "name", None), getattr(self._scope, "addresses", None))
        self._scope.name, self._scope.addresses = _name(name), set()
        try:
            yield
        finally:
            self._scope.name, self._scope.addresses = previous

    def pin(self, host: str, address: str) -> None:
        """Адрес, проверенный pinned.public_target для имени scope этого потока: с ним одним соединение и пускается.
        Вне scope или для другого имени — ничего (соединение получит отказ)."""
        ip = _ip(_name(address))
        if ip is not None and self._scoped(_name(host)):
            self._scope.addresses.add(str(ip))

    def _learn(self, name: str, port: object) -> None:
        """Адреса разрешённого имени. Свой getaddrinfo проходит сторожа (то же имя), но без повторного запроса."""
        if getattr(self._inside, "active", False):
            return
        self._inside.active = True
        try:
            found = {str(_ip(str(info[4][0]))) for info in self._resolve(name, 443 if port is None else port,
                                                                         proto=socket.IPPROTO_TCP)}
        except OSError:
            return              # имя не разрешилось — не разрешится и у вызывающего, он получит свою ошибку
        finally:
            self._inside.active = False
        self._remember(name, found)

    def _remember(self, name: str, found: set[str]) -> None:
        """Сверх предела вытесняются самые старые адреса, а не все: иначе ответ соседнему потоку стёр бы адрес, к
        которому этот поток соединяется сразу после своего getaddrinfo."""
        with self._lock:
            known = self._resolved.setdefault(name, {})
            for address in found:
                known.pop(address, None)
                known[address] = self._now() + 600
            for address in list(known)[:max(0, len(known) - _KEEP_ADDRESSES)]:
                del known[address]

    def wrap(self, getaddrinfo: Callable[..., list]) -> Callable[..., list]:
        """socket.getaddrinfo, который запоминает и ответ вызывающему. Балансировка DNS отдаёт на каждый запрос свой
        набор адресов пула, и ответ на запрос сторожа (_learn) может не содержать адреса, к которому пойдёт соединение.
        Обхода это не открывает: getaddrinfo сам вызывает событие аудита, и неразрешённое имя получает отказ до
        запроса — запоминаются только адреса из ответа для имени из настроек, как и у _learn, в любом потоке. Ответ для
        имени из request_scope не запоминается: его адрес пускает только pin после проверки."""
        def guarded(host, port, *args, **kwargs):
            infos = getaddrinfo(host, port, *args, **kwargs)
            name = _name(host)
            if name and name != "localhost" and _ip(name) is None and not self._scoped(name):
                self._remember(name, {str(_ip(str(info[4][0]))) for info in infos})
            return infos

        return guarded

    def decide(self, event: str, args: tuple) -> str | None:
        """None — можно; иначе вид назначения для журнала: name, private или public."""
        if event in _LOOKUPS:
            name = _name(args[0])
            if not name or name == "localhost" or _ip(name) is not None:
                return None
            if self._scoped(name):
                return None                                     # имя провайдера клиента: только DNS, адреса — pin
            if name not in self._hosts():
                return "name"
            self._learn(name, args[1] if len(args) > 1 else None)
            return None
        address = _destination(event, args)
        if not isinstance(address, tuple):
            return None                                         # AF_UNIX: путь к файлу сокета
        name = _name(address[0])
        ip = _ip(name)
        if name == "localhost" or ip is not None and ip.is_loopback:
            return None
        hosts = self._hosts(address[1] if len(address) > 1 else None)
        if ip is None:                                          # имя в connect разрешается внутри, без события
            return None if name in hosts else "name"
        if any(_ip(host) == ip for host in hosts):
            return None
        if event == "socket.connect" and len(address) > 1 and address[1] == 443 \
                and str(ip) in (getattr(self._scope, "addresses", None) or ()):     # проверенный адрес request_scope
            return None
        with self._lock:
            if any(self._resolved.get(host, {}).get(str(ip), 0) > self._now() for host in hosts):
                return None
        return _kind(ip)

    def hook(self, event: str, args: tuple) -> None:
        if event not in _EVENTS:
            return
        kind = self.decide(event, args)
        if kind is None:
            return
        if event in _LOOKUPS:
            port = args[1] if len(args) > 1 else None
        else:
            address = _destination(event, args)
            port = address[1] if len(address) > 1 else None
        origin = _origin()
        key = (kind, port if isinstance(port, (int, str)) else None, origin)
        with self._lock:
            fresh = key not in self._reported and len(self._reported) < _KEEP_REPORTS
            if fresh:
                self._reported.add(key)
        if fresh:
            try:
                self._report(*key)
            except Exception:           # журнал недоступен — отказ всё равно в силе
                pass
        raise EgressRefused(f"выход в сеть запрещён сторожем службы ({origin}, порт {key[1]})")


_installed: Watch | None = None                  # сторож процесса службы (install), для request_scope


def install(watch: Watch) -> None:
    """Только в процессе службы: снять перехватчик аудита нельзя. socket.create_connection (httpx, httpcore) и
    asyncio берут socket.getaddrinfo при вызове — подмена видна им; кто её обходит, получает прежнюю проверку."""
    global _installed
    sys.addaudithook(watch.hook)
    socket.getaddrinfo = watch.wrap(socket.getaddrinfo)
    _installed = watch


def request_scope(name: str) -> AbstractContextManager[None]:
    """Запрос с адресом провайдера, который прислал клиент (ключ client, pinned.public_target): внутри контекста и только
    в этом потоке сторож пускает DNS-запрос имени name и соединение с адресом, переданным pin, — только на порт 443; на
    выходе всё снимается. Остальным модулям и потокам по-прежнему открыт только список из настроек. Без сторожа — пустой
    контекст."""
    watch = _installed
    return nullcontext() if watch is None else watch.scope(name)


def pin(host: str, address: str) -> None:
    """Проверенный адрес (pinned.Target) имени host — соединению внутри request_scope этого потока. Без сторожа — ничего."""
    watch = _installed
    if watch is not None:
        watch.pin(host, address)
