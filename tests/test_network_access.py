"""Адреса TEST-NET, прямой клиент, настройки с настоящей сессией администратора."""
import os
import re
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from cleaner.web.app import create_app
from cleaner.web.network_access import SETTING, NetworkAccess

PATH = "/settings/networks"
CLIENTS = "192.0.2.0/24 198.51.100.4/32"


def _revision(client):
    page = client.get(PATH)
    assert page.status_code == 200
    return re.search(r'name="revision" value="([^"]+)"', page.text)[1]


@pytest.fixture
def managed(repo, clock, boss):
    app = create_app(repo, clock, secure_cookies=False, client_networks=CLIENTS, host_ip="192.0.2.1")
    with TestClient(app, client=("192.0.2.2", 5001), follow_redirects=False) as admin:
        admin.cookies.update(boss.client.cookies)
        yield admin, app


def test_network_access_applies_to_web_api_and_agents_and_survives_restart(managed, boss, repo, clock):
    admin, app = managed
    version = _revision(admin)
    fields = dict(csrf=boss.csrf, network="198.51.100.4", revision=version, action="revoke")
    with TestClient(app, client=("198.51.100.4", 5002)) as peer:
        assert peer.get("/login").status_code == 200
        assert admin.post(PATH, data=fields).status_code == 303
        for path in ("/login", "/api/v1/chats", "/agent/openai/v1/models"):
            assert peer.get(path, headers={"X-Forwarded-For": "192.0.2.2"}).status_code == 403
        assert admin.post(PATH, data={**fields, "action": "allow"}).status_code == 409
    event = repo.audit_events(event="settings_changed")[0]
    assert event.details == {"section": "networks", "action": "revoke", "count": 1}
    another = create_app(repo, clock, secure_cookies=False, client_networks=CLIENTS, host_ip="192.0.2.1")
    with TestClient(another, client=("198.51.100.4", 5002)) as peer:
        assert peer.get("/login").status_code == 403
        local = TestClient(another, client=("192.0.2.2", 5003), follow_redirects=False)
        local.cookies.update(boss.client.cookies)
        fields.update(action="allow", revision=_revision(local))
        assert local.post(PATH, data=fields).status_code == 303
        assert peer.get("/login").status_code == 200
        local.close()


def test_network_access_prevents_lockout_and_changes_outside_host_profile(managed, boss, ivan, repo):
    admin, app = managed
    with TestClient(app, client=("2001:db8::1", 5010), cookies=boss.client.cookies) as ipv6:
        assert ipv6.get(PATH).status_code == 403
    version = _revision(admin)
    form = dict(csrf=boss.csrf, network="198.51.100.4", revision=version, action="revoke")
    assert admin.post(PATH, data={**form, "csrf": ""}).status_code == 403
    with TestClient(app, client=("192.0.2.3", 5010), cookies=ivan.client.cookies) as user:
        assert user.get(PATH).status_code == 403
        assert user.post(PATH, data={**form, "csrf": ivan.csrf}).status_code == 403
    for action, net in [("allow", "0.0.0.0/0"), ("allow", "198.51.100.0/24"), ("allow", "::1"),
                        ("revoke", "192.0.2.0/24"), ("revoke", "192.0.2.7/25"), ("oops", "198.51.100.4")]:
        assert admin.post(PATH, data={**form, "network": net, "action": action}).status_code == 400
    assert _revision(admin) == version
    assert repo.audit_count("settings_changed") == 0
    assert admin.post(PATH, data={**form, "network": "192.0.2.128/25"}).status_code == 303
    with TestClient(app, client=("192.0.2.129", 5002)) as peer:
        assert peer.get("/login").status_code == 403
        fields = {**form, "network": "192.0.2.129", "action": "allow", "revision": _revision(admin)}
        assert admin.post(PATH, data=fields).status_code == 303
        assert peer.get("/login").status_code == 200
    with TestClient(app, client=("192.0.2.130", 5003)) as other:
        assert other.get("/login").status_code == 403


def test_unmanaged_profile_leaves_access_to_the_host(boss):
    assert "CLIENTS" in boss.get(PATH).text
    assert boss.post(PATH, network="192.0.2.0/24", action="allow").status_code == 400


def test_restored_rules_cannot_expand_the_profile_or_open_new_networks(repo):
    repo.set_setting(SETTING, "192.0.2.0/24 198.51.100.4/32")
    access = NetworkAccess.load(repo, "192.0.2.1", "192.0.2.0/25 203.0.113.5/32")
    assert access.permits("192.0.2.100") and access.permits("127.0.0.1")
    assert not any(access.permits(ip) for ip in ("192.0.2.200", "198.51.100.4", "203.0.113.5"))
    assert list(map(str, access.blocked)) == ["203.0.113.5/32"]
    repo.set_setting(SETTING, "192.0.2.128/26")
    wider = NetworkAccess.load(repo, "192.0.2.1", CLIENTS)
    assert list(map(str, wider.allowed)) == ["192.0.2.128/26"]
    with pytest.raises(ValueError, match="CLIENTS"):
        NetworkAccess.load(repo, "192.0.2.1", None)
    repo.set_setting(SETTING, "")
    assert not NetworkAccess.load(repo, "192.0.2.1", CLIENTS).permits("192.0.2.2")


@pytest.mark.integration
def test_admin_revokes_and_restores_network_in_browser(managed):
    playwright = pytest.importorskip("playwright.sync_api")
    admin, app = managed

    def serve(route):
        req = route.request
        url = urlsplit(req.url)
        assert url.netloc == "localhost"
        headers = {"Content-Type": req.headers["content-type"]} if "content-type" in req.headers else {}
        path = url.path + ("?" + url.query if url.query else "")
        response = admin.request(req.method, path, headers=headers, content=req.post_data_buffer, follow_redirects=True)
        route.fulfill(status=response.status_code, body=response.content, content_type=response.headers["content-type"])

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("CLEANER_TEST_CHROMIUM"))
        page = browser.new_page(viewport={"width": 360, "height": 780})
        page.set_default_timeout(5000)
        page.route("**/*", serve)
        page.goto("http://localhost" + PATH)
        page.get_by_role("button", name="Отозвать доступ для 198.51.100.4/32").click()
        restore = page.get_by_role("button", name="Разрешить доступ для 198.51.100.4/32")
        playwright.expect(restore).to_be_visible()
        assert not app.state.network_access.permits("198.51.100.4")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        restore.click()
        playwright.expect(restore).to_have_count(0)
        assert app.state.network_access.permits("198.51.100.4")
        page.set_viewport_size({"width": 1280, "height": 800})
        page.goto("http://localhost" + PATH + "?lang=en")
        playwright.expect(page.get_by_role("heading", name="Network access")).to_be_visible()
        browser.close()
