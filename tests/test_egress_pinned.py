"""Проверенный публичный адрес провайдера, который прислал клиент (ключ client, план 2026-11-22, Task 2): только https,
все адреса имени публичные, соединение — с проверенным IP, SNI и Host — имя. Сеть не нужна: резолвер подменён,
транспорт — MockTransport. Документационные сети не is_global, поэтому публичный адрес в тестах — 8.8.8.8."""
import socket

import httpx
import pytest

from cleaner.egress import ProviderError
from cleaner.egress import forward as egress
from cleaner.egress.forward import ProviderLimit, forward, get
from cleaner.egress.pinned import Target, public_target
from tests.test_agent_egress import KEY, connection, outgoing

NAME = "api.provider.example"
TARGET = Target(f"https://{NAME}/v1", NAME, 443, "8.8.8.8")


def resolver(*addresses):
    return lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]


def test_public_name_is_pinned():
    t = public_target(f"https://{NAME}/v1", resolver("8.8.8.8", "8.8.4.4"))
    assert (t.url, t.host, t.port, t.address) == (f"https://{NAME}/v1", NAME, 443, "8.8.8.8")
    assert public_target(f"https://{NAME.upper()}:8443/v1", resolver("8.8.8.8")).port == 8443
    literal = public_target("https://8.8.8.8/v1", resolver())
    assert (literal.host, literal.address) == ("8.8.8.8", "8.8.8.8")
    # NAT64 и IPv4-translated с публичным IPv4 внутри — публичные (сеть только IPv6 с DNS64).
    assert public_target(f"https://{NAME}/v1", resolver("64:ff9b::808:808", "::ffff:0:808:808")).address == "64:ff9b::808:808"


@pytest.mark.parametrize("url, addresses", [
    (f"http://{NAME}/v1", ["8.8.8.8"]),                    # не https
    ("http://127.0.0.1:8080/v1", []),                       # и петля по http — тоже
    (f"https://user:pw@{NAME}/v1", ["8.8.8.8"]),           # логин в адресе
    (f"https://{NAME}/v1", ["8.8.8.8", "10.0.0.5"]),       # смесь публичного и частного — отказ
    (f"https://{NAME}/v1", ["127.0.0.1"]),
    (f"https://{NAME}/v1", ["::ffff:10.0.0.5"]),           # частный IPv4 внутри IPv6
    (f"https://{NAME}/v1", ["100.64.0.1"]),                # CGNAT
    # Ревью I2: IPv4 внутри IPv6 — как IPv4; is_global считает эти адреса публичными.
    (f"https://{NAME}/v1", ["64:ff9b::7f00:1"]),           # NAT64: 127.0.0.1
    ("https://[64:ff9b::a00:5]/v1", []),                    # NAT64: 10.0.0.5
    (f"https://{NAME}/v1", ["64:ff9b:1::808:808"]),        # NAT64 локального назначения — целиком
    (f"https://{NAME}/v1", ["::a00:5"]),                   # IPv4-compatible
    (f"https://{NAME}/v1", ["::808:808"]),                 # IPv4-compatible и с публичным — целиком
    (f"https://{NAME}/v1", ["::ffff:0:a00:5"]),            # IPv4-translated: 10.0.0.5
    (f"https://{NAME}/v1", ["fec0::1"]),                   # site-local
    (f"https://{NAME}/v1", ["224.0.0.1"]),                # IPv4 multicast
    (f"https://{NAME}/v1", ["ff02::1"]),                  # IPv6 multicast
    (f"https://{NAME}/v1", ["::ffff:224.0.0.1"]),         # IPv4 multicast в mapped-адресе
    (f"https://{NAME}/v1", ["64:ff9b::e000:1"]),           # IPv4 multicast внутри NAT64
    (f"https://{NAME}/v1", ["2002:7f00:1::1"]),            # 6to4: 127.0.0.1
    (f"https://{NAME}/v1", ["2001:0:4136:e378:8000:63bf:f5ff:fffa"]),       # Teredo: клиент 10.0.0.5
    ("https://10.0.0.5/v1", []), ("https://[::1]/v1", []), ("https://169.254.169.254/v1", []),
    (f"https://{NAME}/v1", []),                             # не разрешилось
    ("https:///v1", []),
])
def test_non_public_targets_are_refused(url, addresses):
    with pytest.raises(ValueError):
        public_target(url, resolver(*addresses))


def test_unresolvable_name_is_a_value_error():
    def fail(*args, **kwargs):
        raise socket.gaierror("нет такого имени")

    with pytest.raises(ValueError):
        public_target(f"https://{NAME}/v1", fail)


def test_forward_connects_to_the_pinned_address(state, settings):
    seen = []
    transport = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={}))
    out, _ = outgoing(state, settings)
    upstream = forward(out, connection(TARGET.url), state, settings, transport=transport, target=TARGET)
    upstream.close()
    assert str(seen[0].url) == "https://8.8.8.8/v1/v1/messages?beta=true"
    assert seen[0].headers["host"] == NAME and seen[0].extensions["sni_hostname"] == NAME
    assert seen[0].headers["authorization"] == f"Bearer {KEY}"


def test_forward_keeps_a_non_default_port_in_host(state, settings):
    seen = []
    transport = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={}))
    target = Target(f"https://{NAME}:8443/v1", NAME, 8443, "8.8.8.8")
    out, _ = outgoing(state, settings)
    forward(out, connection(target.url), state, settings, transport=transport, target=target).close()
    assert (seen[0].url.host, seen[0].url.port, seen[0].headers["host"]) == ("8.8.8.8", 8443, f"{NAME}:8443")


def test_forward_refuses_an_address_other_than_the_checked_one(state, settings):
    transport = httpx.MockTransport(lambda r: pytest.fail("запрос ушёл не по проверенному адресу"))
    out, _ = outgoing(state, settings)
    for url in ("https://other.provider.example/v1", f"https://{NAME}:8443/v1", f"http://{NAME}/v1"):
        with pytest.raises(ValueError):
            forward(out, connection(url), state, settings, transport=transport, target=TARGET)


def test_pool_separates_pinned_addresses():
    """Пул httpx сверяет соединение по адресу запроса, а он — IP: клиент — на имя и проверенный адрес, иначе
    соединение с SNI одного имени досталось бы другому, а смена адреса имени — старому соединению."""
    egress.close_clients()
    try:
        first, _ = egress._lease(f"https://{NAME}/v1", "8.8.8.8")
        assert egress._lease(f"https://{NAME}/v1/models", "8.8.8.8")[0] is first
        assert egress._lease(f"https://{NAME}/v1", "8.8.4.4")[0] is not first
        assert egress._lease("https://other.provider.example/v1", "8.8.8.8")[0] is not first
        assert egress._client(f"https://{NAME}/v1") is not first
    finally:
        egress.close_clients()


def test_pinned_pool_is_bounded_and_closes_evicted_clients_after_use(monkeypatch):
    """Ревью I3: адрес выбирает пользователь Studio — клиентов проверенных адресов не больше PINNED_CLIENTS. Вытесненный
    свободный клиент закрывается сразу, занятый — после своего последнего ответа, а не посреди потока."""
    egress.close_clients()
    monkeypatch.setattr(egress, "PINNED_CLIENTS", 4)
    try:
        busy, release_busy = egress._lease(f"https://{NAME}/v1", "8.8.8.8")          # идёт поток ответа
        idle, release_idle = egress._lease(f"https://{NAME}/v1", "8.8.4.4")
        release_idle()
        for n in range(1, 10):
            egress._lease(f"https://h{n}.provider.example/v1", "8.8.8.8")[1]()
        assert len(egress._pinned) == 4
        assert idle.is_closed and not busy.is_closed
        release_busy()
        release_busy()                                                              # повтор release — ничего
        assert busy.is_closed
        assert egress._lease(f"https://{NAME}/v1", "8.8.8.8")[0] is not busy         # вытесненный не возвращается
    finally:
        egress.close_clients()


def test_pinned_lease_is_released_by_get_and_by_the_upstream(state, settings, monkeypatch):
    """Каждый запрос get и каждый ответ forward отпускает клиент пула ровно один раз — и при ошибке соединения."""
    leases = []
    real = egress._lease

    def counting(url, address):
        client, release = real(url, address)
        lease = egress._pinned[f"https://{NAME}:443@{address}"]
        leases.append(lease)
        return client, release

    def reply(request):
        return httpx.Response(200, json={})

    egress.close_clients()
    monkeypatch.setattr(egress, "_lease", counting)
    monkeypatch.setattr(httpx.Client, "send", lambda self, request, **kwargs: reply(request))
    try:
        get(f"https://{NAME}/v1/models", {}, TARGET, limit=1024)
        out, _ = outgoing(state, settings)
        upstream = forward(out, connection(TARGET.url), state, settings, target=TARGET)
        assert leases[-1].users == 1
        upstream.close()
        upstream.close()

        def fail(self, request, **kwargs):
            raise httpx.ConnectError("нет связи", request=request)

        monkeypatch.setattr(httpx.Client, "send", fail)
        with pytest.raises(ProviderError):
            forward(out, connection(TARGET.url), state, settings, target=TARGET)
        assert [lease.users for lease in leases] == [0, 0, 0] and leases[0] is leases[2]
    finally:
        egress.close_clients()


def test_get_reads_from_the_pinned_address_without_the_key():
    seen = []

    def reply(request):
        seen.append(request)
        return httpx.Response(200, json={"data": [{"id": "m-1"}], "echo": KEY}, headers={"request-id": f"r {KEY}"})

    status, headers, body = get(f"https://{NAME}/v1/models", {"Authorization": f"Bearer  {KEY}"}, TARGET,
                                limit=1 << 16, transport=httpx.MockTransport(reply))
    assert str(seen[0].url) == "https://8.8.8.8/v1/models" and seen[0].method == "GET"
    assert seen[0].headers["host"] == NAME and seen[0].extensions["sni_hostname"] == NAME
    assert seen[0].headers["authorization"] == f"Bearer  {KEY}"
    assert status == 200 and headers["content-type"] == "application/json" and headers["request-id"] == "r ***"
    assert KEY not in body.decode() and b'"m-1"' in body


def test_get_refuses_redirects_oversize_and_foreign_hosts():
    redirect = httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": "http://10.0.0.5/"}))
    with pytest.raises(ProviderError, match="переадрес"):
        get(f"https://{NAME}/v1/models", {}, TARGET, limit=1024, transport=redirect)
    big = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 2048))
    with pytest.raises(ProviderLimit):
        get(f"https://{NAME}/v1/models", {}, TARGET, limit=1024, transport=big)
    with pytest.raises(ValueError):
        get("https://other.provider.example/v1/models", {}, TARGET, limit=1024,
            transport=httpx.MockTransport(lambda r: pytest.fail("запрос ушёл не по проверенному адресу")))


@pytest.mark.parametrize("error, kind", [(httpx.ConnectError, ProviderError), (httpx.ReadTimeout, egress.ProviderTimeout)])
def test_get_connection_errors_hide_the_key(error, kind):
    def fail(request):
        raise error(f"не удалось, ключ {KEY}", request=request)

    with pytest.raises(kind) as caught:
        get(f"https://{NAME}/v1/models", {"Authorization": f"Bearer {KEY}"}, TARGET, limit=1024,
            transport=httpx.MockTransport(fail))
    assert KEY not in str(caught.value) and KEY not in repr(caught.value)


@pytest.mark.parametrize("suffix", [":0/v1", ":65536/v1", ":bad/v1", "/v1?debug=1", "/v1#fragment", "/v1\n"])
def test_invalid_provider_endpoints_are_rejected_before_connection(suffix):
    from cleaner.egress.cloud import check_url
    from cleaner.egress.pinned import upstream_address

    url = f"https://{NAME}{suffix}"
    for check in (check_url, upstream_address, lambda s: egress._pin(s, TARGET)):
        with pytest.raises(ValueError):
            check(url)
