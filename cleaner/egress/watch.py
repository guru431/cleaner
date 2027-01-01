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

from cleaner.native import rust

# Отсеиваем прочие события до вызова расширения: перехватчик работает на всём процессе.
_EVENTS = frozenset({"socket.getaddrinfo", "socket.gethostbyname", "socket.connect", "socket.sendto", "socket.sendmsg",
                     "socket.gethostbyaddr", "socket.getnameinfo"})
# Модули, через которые идёт соединение: источник — первый модуль вне их.
_PLUMBING = (
    "socket", "ssl", "selectors", "asyncio", "concurrent", "threading", "anyio", "httpx", "httpcore", "h11", "h2",
    "urllib", "urllib3", "requests", "http", "cleaner.egress.watch",
)
_KEEP_ADDRESSES = 64                 # адресов одного имени: у сетей доставки их бывает много, но не бесконечно
_KEEP_REPORTS = 256                  # разных отказов в журнал за жизнь процесса


class EgressRefused(ConnectionError):
    """Сторож службы не пустил соединение: адреса нет среди разрешённых."""


_name = rust.agent_dns_host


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
        self._resolved = rust.AgentDns()
        self._reported: set[tuple[str, object, str]] = set()
        self._lock = threading.Lock()
        self._inside = threading.local()
        self._scope = threading.local()                      # name, addresses — запрос с адресом провайдера клиента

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
        rust.agent_dns_pin(self, host, address)

    def _learn(self, name: str, port: object) -> None:
        """Адреса разрешённого имени. Свой getaddrinfo проходит сторожа (то же имя), но без повторного запроса."""
        if getattr(self._inside, "active", False):
            return
        self._inside.active = True
        try:
            found = {str(info[4][0]) for info in self._resolve(name, 443 if port is None else port,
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
            self._resolved.remember(name, list(found), self._now(), _KEEP_ADDRESSES)

    def wrap(self, getaddrinfo: Callable[..., list]) -> Callable[..., list]:
        """socket.getaddrinfo, который запоминает и ответ вызывающему. Балансировка DNS отдаёт на каждый запрос свой
        набор адресов пула, и ответ на запрос сторожа (_learn) может не содержать адреса, к которому пойдёт соединение.
        Обхода это не открывает: getaddrinfo сам вызывает событие аудита, и неразрешённое имя получает отказ до
        запроса — запоминаются только адреса из ответа для имени из настроек, как и у _learn, в любом потоке. Ответ для
        имени из request_scope не запоминается: его адрес пускает только pin после проверки."""
        def guarded(host, port, *args, **kwargs):
            infos = getaddrinfo(host, port, *args, **kwargs)
            name = _name(host)
            if rust.agent_dns_name(name, getattr(self._scope, "name", None)):
                self._remember(name, {str(info[4][0]) for info in infos})
            return infos

        return guarded

    def decide(self, event: str, args: tuple) -> str | None:
        """None — можно; иначе вид назначения для журнала: name, private или public."""
        denied = rust.agent_watch(self, event, args, ipaddress.ip_address)
        return denied[0] if denied else None

    def hook(self, event: str, args: tuple) -> None:
        if event in _EVENTS:
            denied = rust.agent_watch(self, event, args, ipaddress.ip_address)
            if denied is not None:
                rust.agent_watch_refuse(self, *denied, _origin(), _KEEP_REPORTS, EgressRefused)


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
