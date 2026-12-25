"""Сторож выхода в сеть службы (идея «Сторож выхода в сеть во время работы службы»). Перехватчик аудита снять нельзя,
поэтому проверяется Watch напрямую: решение по событиям socket.* и отказ исключением с записью в журнал; настоящий
перехватчик — в отдельном процессе."""
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from cleaner.egress import watch
from cleaner.egress.watch import EgressRefused, Watch, request_scope

PROVIDER = "api.provider.example"


class Fixture:
    def __init__(self):
        self.targets = ["10.20.0.5", PROVIDER]           # локальный шлюз адресом, подключение — именем
        self.reports = []
        self.lookups = []
        self.watch = Watch(lambda: self.targets, lambda *event: self.reports.append(event), self.resolve)

    def resolve(self, name, port, **kwargs):
        self.lookups.append(name)
        # Свой запрос сторожа проходит через его же перехватчик, как у настоящего getaddrinfo.
        self.watch.hook("socket.getaddrinfo", (name, port, 0, 0, 0))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.44", port)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::44", port, 0, 0))]

    def connect(self, host, port=443):
        self.watch.hook("socket.connect", (None, (host, port)))

    def lookup(self, host, port=443):
        self.watch.hook("socket.getaddrinfo", (host, port, 0, 0, 0))


@pytest.fixture
def guard():
    return Fixture()


def test_dns_lookup_preserves_zero_port():
    ports = []
    guard = Watch(lambda: [PROVIDER], lambda *_: None, lambda name, port, **kw: ports.append(port) or [])
    for port in (None, 0):
        guard.hook("socket.getaddrinfo", (PROVIDER, port, 0, 0, 0))
    assert ports == [443, 0]


def test_settings_hosts_loopback_and_local_sockets_pass(guard):
    for host in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost", "10.20.0.5"):
        guard.connect(host)
    guard.watch.hook("socket.connect", (None, "/run/cleaner.sock"))          # AF_UNIX
    guard.lookup("10.20.0.10", 5464)                                      # числовой адрес: uvicorn разбирает свой
    guard.lookup(PROVIDER)
    guard.connect("192.0.2.44")                                             # адрес разрешённого имени
    guard.connect("2001:db8::44%eth0")
    guard.watch.hook("socket.sendto", (None, ("127.0.0.53", 53)))           # DNS по петле
    assert guard.lookups == [PROVIDER] and guard.reports == []


@pytest.mark.parametrize("event, args, kind", [
    ("socket.getaddrinfo", ("huggingface.co", 443, 0, 0, 0), "name"),
    ("socket.connect", (None, ("1.1.1.1", 443)), "public"),
    ("socket.connect", (None, ("2606:4700::1111", 443, 0, 0)), "public"),
    ("socket.connect", (None, ("10.20.0.6", 30000)), "private"),
    ("socket.connect", (None, ("cdn.example", 80)), "name"),
    ("socket.sendto", (None, ("8.8.8.8", 53)), "public"),
])
def test_address_outside_the_settings_is_refused_and_logged_once(guard, event, args, kind):
    for _ in range(2):
        with pytest.raises(EgressRefused) as refused:
            guard.watch.hook(event, args)
        assert isinstance(refused.value, OSError)
    [(logged_kind, port, origin)] = guard.reports
    assert (logged_kind, port) == (kind, args[1] if event == "socket.getaddrinfo" else args[1][1])
    assert origin == __name__
    assert guard.lookups == []                                              # имя не ушло и в DNS сторожа


def test_name_and_reverse_lookups_of_allowed_hosts_pass(guard):
    """FINDINGS «Сторож выхода в сеть не перехватывает gethostbyname, gethostbyaddr и getnameinfo»: имя из настроек
    разрешается и gethostbyname — сторож узнаёт его адреса; обратный запрос — для петли и адреса из списка."""
    guard.watch.hook("socket.gethostbyname", (PROVIDER,))
    guard.connect("192.0.2.44")                                             # адрес, узнанный при gethostbyname
    for host in ("192.0.2.44", "10.20.0.5", "127.0.0.1", "localhost", PROVIDER):
        guard.watch.hook("socket.gethostbyaddr", (host,))
    guard.watch.hook("socket.getnameinfo", (("2001:db8::44", 443, 0, 0),))
    guard.watch.hook("socket.getnameinfo", (("::1", 8080),))
    assert guard.lookups == [PROVIDER] and guard.reports == []


@pytest.mark.parametrize("event, args, kind, port", [
    ("socket.gethostbyname", ("huggingface.co",), "name", None),
    ("socket.gethostbyaddr", ("1.1.1.1",), "public", None),
    ("socket.gethostbyaddr", ("10.20.0.6",), "private", None),
    ("socket.gethostbyaddr", ("cdn.example",), "name", None),
    ("socket.getnameinfo", (("2606:4700::1111", 443, 0, 0),), "public", 443),
], ids=["gethostbyname", "gethostbyaddr_public", "gethostbyaddr_private", "gethostbyaddr_name", "getnameinfo"])
def test_lookups_in_c_code_outside_the_settings_are_refused(guard, event, args, kind, port):
    """gethostbyname(_ex), gethostbyaddr и getnameinfo разрешают в коде C мимо обёртки getaddrinfo: имя не из списка —
    отказ до запроса DNS, обратный запрос адреса не из списка — тоже."""
    with pytest.raises(EgressRefused):
        guard.watch.hook(event, args)
    [(logged_kind, logged_port, origin)] = guard.reports
    assert (logged_kind, logged_port, origin) == (kind, port, __name__)
    assert guard.lookups == []


def test_allowed_list_follows_the_settings(guard):
    guard.lookup(PROVIDER)
    guard.targets.remove(PROVIDER)                                          # подключение удалили
    with pytest.raises(EgressRefused):
        guard.connect("192.0.2.44")
    with pytest.raises(EgressRefused):
        guard.lookup(PROVIDER)
    guard.targets.append("llm.example")
    guard.connect("llm.example")


def test_address_is_not_written_to_the_journal(guard):
    """FR-11.2: имя узла может прийти из документа — в журнал идут вид, порт и модуль, не адрес."""
    with pytest.raises(EgressRefused) as refused:
        guard.lookup("files.client-secret.example")
    assert "client-secret" not in repr(guard.reports) and "client-secret" not in str(refused.value)


def test_address_from_the_callers_own_lookup_passes_when_dns_rotates():
    """Ревью: балансировка DNS отдаёт при каждом запросе другой набор адресов пула. Сторож узнаёт адреса своим
    запросом, а соединение идёт по адресу из ответа вызывающему: обёртка getaddrinfo запоминает и его. Адрес, которого
    не было ни в одном ответе для разрешённого имени, — по-прежнему отказ."""
    pool, answers, reports = [f"192.0.2.{n}" for n in range(1, 41)], [], []

    def resolve(name, port, *args, **kwargs):
        watch.hook("socket.getaddrinfo", (name, port, 0, 0, 0))            # событие аудита настоящего getaddrinfo
        first = len(answers) * 4
        answers.append(name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (pool[first + n], port)) for n in range(4)]

    watch = Watch(lambda: [PROVIDER], lambda *event: reports.append(event), resolve)
    infos = watch.wrap(resolve)(PROVIDER, 443)
    assert answers == [PROVIDER, PROVIDER]                                # запрос сторожа и запрос вызывающего
    for info in infos:
        watch.hook("socket.connect", (None, info[4]))
    with pytest.raises(EgressRefused):
        watch.hook("socket.connect", (None, (pool[-1], 443)))
    with pytest.raises(EgressRefused):                                    # неразрешённое имя ответа не получает
        watch.wrap(resolve)("cdn.example", 443)
    assert len(reports) == 2 and answers == [PROVIDER, PROVIDER]


def test_full_address_list_drops_the_oldest_not_a_neighbours_fresh_answer():
    """Переполнение списка адресов имени вытесняет самые старые: ответ соседнему потоку не стирает адреса, которые
    этот поток получил только что и к которым сейчас соединится."""
    pool, calls = [f"198.51.100.{n}" for n in range(1, 101)], []

    def resolve(name, port, *args, **kwargs):           # без события аудита: только ответы вызывающим
        first = len(calls) * 4
        calls.append(name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (pool[first + n], port)) for n in range(4)]

    watch = Watch(lambda: [PROVIDER], lambda *event: None, resolve)
    for _ in range(15):
        watch.wrap(resolve)(PROVIDER, 443)              # 60 адресов
    mine = watch.wrap(resolve)(PROVIDER, 443)           # 64 — список полон
    watch.wrap(resolve)(PROVIDER, 443)                  # соседний поток: 68 — сверх предела
    for info in mine:
        watch.hook("socket.connect", (None, info[4]))
    with pytest.raises(EgressRefused):                  # вытеснен самый старый ответ
        watch.hook("socket.connect", (None, (pool[0], 443)))


CLIENT_PROVIDER = "llm.client-provider.example"            # адрес провайдера прислал клиент (ключ client)


def test_request_scope_allows_only_the_pinned_address_on_443(guard, monkeypatch):
    """План 2026-11-22, Task 2; ревью I1, M2: на время запроса с ключом client сторож пускает DNS-запрос только имени этого
    запроса, а соединение — только с адресом, проверенным public_target (pin), только connect и только на порт 443,
    только в этом потоке; собственный ответ DNS сторожа и ответ вызывающему не пускают; на выходе всё снимается."""
    monkeypatch.setattr(watch, "_installed", guard.watch)
    other = []

    def neighbour():
        for call in (lambda: guard.lookup(CLIENT_PROVIDER), lambda: guard.connect("192.0.2.44")):
            try:
                call()
            except EgressRefused:
                other.append("refused")

    def caller(name, port, *args, **kwargs):
        guard.watch.hook("socket.getaddrinfo", (name, port, 0, 0, 0))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.77", port))]

    with request_scope(CLIENT_PROVIDER):
        guard.lookup(CLIENT_PROVIDER.upper() + ".")
        guard.watch.wrap(caller)(CLIENT_PROVIDER, 443)
        for address in ("192.0.2.44", "192.0.2.77"):                         # ответы DNS без проверки — не пропуск
            with pytest.raises(EgressRefused):
                guard.connect(address)
        watch.pin("cdn.example", "192.0.2.45")                              # другое имя — не пропуск
        watch.pin(CLIENT_PROVIDER, "192.0.2.44")
        guard.connect("192.0.2.44")
        with pytest.raises(EgressRefused):
            guard.connect("192.0.2.44", 8443)                               # только порт 443
        with pytest.raises(EgressRefused):
            guard.connect("192.0.2.44", 25)
        with pytest.raises(EgressRefused):
            guard.watch.hook("socket.sendto", (None, ("192.0.2.44", 443)))  # только connect
        with pytest.raises(EgressRefused):
            guard.lookup("cdn.example")                                     # прочие имена — как раньше
        with pytest.raises(EgressRefused):
            guard.connect("192.0.2.45")
        thread = threading.Thread(target=neighbour)
        thread.start()
        thread.join()
    assert other == ["refused", "refused"]
    assert guard.lookups == []                                              # сторож имя провайдера сам не разрешает
    with pytest.raises(EgressRefused):
        guard.lookup(CLIENT_PROVIDER)
    with pytest.raises(EgressRefused):
        guard.connect("192.0.2.44")
    assert CLIENT_PROVIDER not in guard.watch._resolved                    # общий список имён настроек не растёт


def test_request_scope_pins_a_literal_address(guard, monkeypatch):
    """Ревью M1: у IP в адресе провайдера DNS-запроса нет — соединение пускает pin проверенного адреса."""
    monkeypatch.setattr(watch, "_installed", guard.watch)
    with request_scope("8.8.8.8"):
        with pytest.raises(EgressRefused):
            guard.connect("8.8.8.8")
        watch.pin("8.8.8.8", "8.8.8.8")
        guard.connect("8.8.8.8")
    with pytest.raises(EgressRefused):
        guard.connect("8.8.8.8")


def test_request_scope_without_a_watch_is_empty(monkeypatch, guard):
    monkeypatch.setattr(watch, "_installed", None)
    with request_scope(CLIENT_PROVIDER) as scope:
        assert scope is None
        assert watch.pin(CLIENT_PROVIDER, "8.8.8.8") is None
        with pytest.raises(EgressRefused):
            guard.connect("8.8.8.8")
    assert watch._installed is None
    with pytest.raises(EgressRefused):
        guard.connect("8.8.8.8")


_PROCESS = """
import asyncio, socket
from cleaner.egress import watch

reports = []
watch.install(watch.Watch(lambda: ["localhost"], lambda *event: reports.append(event)))
with socket.create_server(("127.0.0.1", 0)) as server:
    socket.create_connection(server.getsockname(), timeout=2).close()

    async def loop_connect():
        reader, writer = await asyncio.open_connection(*server.getsockname())
        writer.close()

    asyncio.run(loop_connect())
for call in (
    lambda: socket.getaddrinfo("files.example", 443), lambda: socket.create_connection(("192.0.2.1", 443), timeout=5),
    lambda: socket.gethostbyname_ex("files.example"), lambda: socket.gethostbyaddr("192.0.2.1"),
    lambda: socket.getnameinfo(("192.0.2.1", 443), 0),
):
    try:
        call()
    except watch.EgressRefused:
        pass
    else:
        raise SystemExit("пропущено")
print(sorted(kind for kind, port, origin in reports))
"""


def test_audit_hook_refuses_in_a_real_process():
    """Настоящие события аудита (их аргументы, asyncio, петля): петля работает, имя и внешний адрес — отказ сразу,
    а не по истечении ожидания соединения."""
    done = subprocess.run(
        [sys.executable, "-c", _PROCESS], cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=20,
    )
    assert done.returncode == 0, done.stderr.decode(errors="replace")[-2000:]
    assert done.stdout.decode().split() == ["['name',", "'name',", "'private',", "'private']"]


def test_sendmsg_checks_the_configured_port_and_dns_expiry(monkeypatch):
    stamp = [1]
    guard = Watch(lambda: [("local.example", 8443)], lambda *args: None, now=lambda: stamp[0])
    guard._remember("local.example", {"192.0.2.3"})
    guard.hook("socket.sendmsg", (None, None))
    guard.hook("socket.sendmsg", (None, ("192.0.2.3", 8443)))
    monkeypatch.setattr(watch, "_KEEP_REPORTS", 1)
    for port in (443, 8000):
        with pytest.raises(EgressRefused):
            guard.hook("socket.sendmsg", (None, ("192.0.2.3", port)))
    assert len(guard._reported) == 1
    stamp[0] += 601
    with pytest.raises(EgressRefused):
        guard.hook("socket.connect", (None, ("192.0.2.3", 8443)))
