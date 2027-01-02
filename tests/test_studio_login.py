import base64
import hashlib
import hmac
import json
import os
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from cleaner.egress import studio_oidc
from cleaner.web import auth
from cleaner.web.deps import WORKSPACE_COOKIE, session_hash


OIDC = studio_oidc.StudioOIDC("https://studio.example", "https://cleaner.example/login/studio/callback", "a" * 43)
SUBJECT = "1" * 32
ACCESS = "b" * 43
TOKEN_HASH = base64.urlsafe_b64encode(hashlib.sha256(ACCESS.encode()).digest()[:16]).decode().rstrip("=")
CALLBACK = studio_oidc.CALLBACK_PATH
FLOW_COOKIE = "__Host-cleaner_studio_login"


@pytest.mark.parametrize("status,length,elapsed,error", [
    (400, 2, 0, studio_oidc.Refused), (401, 2, 0, studio_oidc.Refused), (403, 2, 0, studio_oidc.Refused),
    (500, 2, 0, studio_oidc.Unavailable), (200, 16_385, 0, studio_oidc.Unavailable),
    (200, 2, 5.01, studio_oidc.Unavailable), (200, 16_384, 5, None),
])
def test_oidc_request_enforces_status_size_and_deadline(monkeypatch, status, length, elapsed, error):
    client = httpx.Client
    transport = httpx.MockTransport(lambda request: httpx.Response(status, content=b"{}".ljust(length)))
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client(transport=transport, **kwargs))
    ticks = iter([0, elapsed])
    oidc = studio_oidc.StudioOIDC("https://127.0.0.1", OIDC.redirect_uri, "test", monotonic=ticks.__next__)
    if error:
        with pytest.raises(error):
            oidc._request("GET", "/oidc/userinfo")
    else:
        assert oidc._request("GET", "/oidc/userinfo") == {}


@pytest.mark.parametrize("slots,path", [
    ("_REMOTE_SLOTS", "/oidc/userinfo"), ("_WORKSPACE_SLOTS", "/oidc/workspace-token"),
])
def test_oidc_busy_issuer_rejects_before_opening_connection(monkeypatch, slots, path):
    from threading import BoundedSemaphore

    occupied = BoundedSemaphore(0)
    monkeypatch.setattr(studio_oidc, slots, occupied)
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: pytest.fail("unexpected request"))
    with pytest.raises(studio_oidc.Unavailable):
        OIDC._request("GET", path)


@dataclass
class Studio:
    clock: object
    key: object
    codes: dict = field(default_factory=dict)
    manual_tokens: dict = field(default_factory=dict)
    requests: list = field(default_factory=list)
    status: Exception | None = None

    def code(self, nonce, subject=SUBJECT, **claims):
        code = auth.new_token()
        issued = int(self.clock.now().timestamp())
        self.codes[code] = {"iss": OIDC.issuer, "aud": "cleaner", "sub": subject, "iat": issued, "exp": issued + 90,
                            "nonce": nonce, "at_hash": TOKEN_HASH, "preferred_username": "studio-user", **claims}
        return code

    def request(self, method, path, **options):
        self.requests.append(path)
        if path == "/oidc/token":
            assert method == "POST" and options["auth"] == ("cleaner", OIDC.client_secret)
            assert options["data"]["redirect_uri"] == OIDC.redirect_uri
            assert options["data"]["grant_type"] == "authorization_code"
            assert studio_oidc.TOKEN.fullmatch(options["data"]["code_verifier"])
            claims = self.codes.pop(options["data"]["code"], None)
            if claims is None:
                raise studio_oidc.Refused()
            return {"token_type": "Bearer", "access_token": ACCESS,
                    "id_token": jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "test"})}
        if path == "/oidc/jwks":
            assert method == "GET"
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
            return {"keys": [dict(jwk, kid="test", use="sig")]}
        if path == "/oidc/manual-userinfo":
            assert method == "POST" and options["auth"] == ("cleaner", OIDC.client_secret)
            identity = self.manual_tokens.pop(options["json"]["token"], None)
            if identity is None:
                raise studio_oidc.Refused()
            return identity
        assert (method, path, options["headers"]) == ("GET", "/oidc/userinfo", {"Authorization": f"Bearer {ACCESS}"})
        if self.status:
            raise self.status
        return {"sub": SUBJECT}

    def manual_token(self, subject=SUBJECT):
        token = "sm1_" + auth.new_token()
        self.manual_tokens[token] = {"sub": subject, "preferred_username": "studio-user"}
        proof = hmac.new(OIDC.client_secret.encode(), token.encode(), hashlib.sha256).hexdigest()
        return f"{token}.{proof}"


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def studio(app, clock, monkeypatch, signing_key):
    fake = Studio(clock, signing_key)
    app.state.studio_oidc = OIDC
    app.state.secure_cookies = True

    def request(self, method, path, **options):
        assert self == OIDC
        return fake.request(method, path, **options)

    monkeypatch.setattr(studio_oidc.StudioOIDC, "_request", request)
    return fake


@pytest.fixture
def tls_browser(studio, browser):
    def make():
        b = browser()
        b.client.base_url = "https://cleaner.example"
        return b

    return make


def begin(browser):
    response = browser.get("/login/studio")
    assert response.status_code == 303
    assert "HttpOnly" in response.headers["set-cookie"] and "SameSite=lax" in response.headers["set-cookie"]
    uri = urlsplit(response.headers["location"])
    assert (uri.scheme, uri.netloc, uri.path) == ("https", "studio.example", "/oidc/authorize")
    params = parse_qs(uri.query)
    assert params["client_id"] == ["cleaner"] and params["redirect_uri"] == [OIDC.redirect_uri]
    assert params["response_type"] == ["code"] and params["code_challenge_method"] == ["S256"]
    return params["state"][0], params["nonce"][0]


def login(browser, studio, subject=SUBJECT, **claims):
    state, nonce = begin(browser)
    return browser.get(CALLBACK, state=state, code=studio.code(nonce, subject, **claims))


def test_only_configured_services_show_studio_login(browser):
    b = browser()
    assert "Войти через Студию" not in b.get("/login").text
    assert b.get("/login/studio").status_code == 404


@pytest.mark.integration
def test_studio_login_opens_without_a_draft_warning_when_credentials_are_filled(tls_browser):
    playwright = pytest.importorskip("playwright.sync_api")
    cleaner = tls_browser()

    redirects = []

    def serve(route):
        url = urlsplit(route.request.url)
        assert url.netloc == "cleaner.example"
        response = cleaner.get(url.path)
        if url.path == "/login/studio":
            redirects.append((response.status_code, urlsplit(response.headers["location"])))
            route.fulfill(status=200, body="Redirect checked")
            return
        route.fulfill(status=response.status_code, body=response.content,
                      headers={k: v for k, v in response.headers.items() if k not in ("content-length", "set-cookie")})

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.getenv("CLEANER_TEST_CHROMIUM"))
        try:
            page = browser.new_page()
            page.set_default_timeout(3000)
            page.route("**/*", serve)
            dialogs = []

            def dismiss(dialog):
                dialogs.append(dialog.message)
                dialog.dismiss()

            page.on("dialog", dismiss)
            assert page.goto("https://cleaner.example/login").ok
            page.locator('[autocomplete="username"]').fill("local-user")
            page.locator('[autocomplete="current-password"]').fill("synthetic-password")
            page.locator('a[href="/login/studio"]').click()
            assert not dialogs
            [(status, location)] = redirects
            assert status == 303
            assert (location.scheme, location.netloc, location.path) == ("https", "studio.example", "/oidc/authorize")
            assert location.query
        finally:
            browser.close()


def test_first_login_provisions_one_profile_and_access_can_be_revoked(tls_browser, studio, repo):
    admin, b = tls_browser(), tls_browser()
    admin.user("boss", "admin")
    admin.login("boss")
    assert "Вход через Студию" in admin.get("/settings/users").text
    assert "Войти через Студию" in b.get("/login").text
    assert not repo.studio_access(OIDC.issuer)
    response = login(b, studio)
    assert response.status_code == 200 and 'url=/chats' in response.text
    assert any("SameSite=strict" in value and "Secure" in value for value in response.headers.get_list("set-cookie"))
    user = repo.user_by_login("studio-user")
    assert user.role == "user" and user.auth_source == "studio" and not user.password_hash
    assert SUBJECT in admin.get("/settings/users").text
    assert b.get("/").headers["location"] == "/chats"
    b.csrf = repo.session(auth.token_hash(b.client.cookies["cleaner_session"])).csrf
    assert b.post(f"/settings/users/studio/{SUBJECT}", enabled="no").status_code == 403
    assert admin.post(f"/settings/users/studio/{SUBJECT}", enabled="no").status_code == 303
    assert b.get("/").headers["location"] == "/login"
    denied = login(b, studio)
    assert denied.status_code == 403 and "Доступ к Cleaner для этой учётной записи Студии отключён" in denied.text
    assert admin.post(f"/settings/users/studio/{SUBJECT}", enabled="yes").status_code == 303
    assert login(b, studio, preferred_username="renamed").status_code == 200
    assert repo.user_by_login("studio-user").id == user.id
    assert repo.user_by_login("renamed") is None


def test_manual_sso_reuses_the_browser_profile_and_limits_the_cleanup_token(tls_browser, studio, repo):
    browser = tls_browser()
    assert login(browser, studio).status_code == 200
    profile = repo.user_by_login("studio-user")
    client = tls_browser().client
    base = "/api/v1/manual"

    def headers(token=None):
        return {"Authorization": "Bearer " + (token or studio.manual_token())}

    token = studio.manual_token()
    assert client.get("/api/v1/chats", headers=headers(token)).status_code == 401
    assert client.get(base + "/access", headers=headers(token)).json() == {"owner": profile.id}
    assert client.get(base + "/access", headers=headers(token)).status_code == 401
    calls = len(studio.requests)
    altered = token[:-1] + ("0" if token[-1] != "0" else "1")
    assert client.get(base + "/access", headers=headers(altered)).status_code == 401
    assert len(studio.requests) == calls

    chat = uuid.uuid4().hex
    cleanup = "sd1_" + auth.new_token()
    url = f"{base}/chats/{chat}"
    request = {"id": chat, "cleanup_digest": auth.token_hash(cleanup)}
    for _ in range(2):
        assert client.put(base + "/chats", headers=headers(), json=request).status_code == 204
    assert repo.chat(chat).user_id == profile.id
    assert repo.studio_manual_cleanup(chat) == request["cleanup_digest"]
    assert client.get(url, headers=headers(studio.manual_token("2" * 32))).status_code == 404
    assert client.get(url, headers=headers(cleanup)).status_code == 401
    assert client.delete(f"/api/v1/chats/{chat}", headers=headers("sd1_" + auth.new_token())).status_code == 401
    assert repo.set_studio_access(OIDC.issuer, SUBJECT, False)
    assert client.get(url, headers=headers()).status_code == 403
    assert client.delete(f"/api/v1/chats/{chat}", headers=headers(cleanup)).status_code == 204
    assert repo.chat(chat) is None and repo.studio_manual_cleanup(chat) is None


def test_manual_history_reads_own_cleaner_chats(tls_browser, studio, repo):
    browser = tls_browser()
    assert login(browser, studio).status_code == 200
    profile = repo.user_by_login("studio-user")
    browser.csrf = repo.session(auth.token_hash(browser.client.cookies["cleaner_session"])).csrf
    chat = browser.chat("Чат из Cleaner")
    assert browser.post(f"/chats/{chat}/input", text="Почта test@example.org").status_code == 303
    assert browser.post(f"/chats/{chat}/answer", answer="Ответ для <EMAIL_1>").status_code == 303

    for kind in ("studio_manual", "client", "agent"):
        repo.create_chat(profile.id, kind, kind=kind)
    foreign = repo.create_chat(browser.user("separate-cleaner-user"), "Чужой чат")
    base = "/api/v1/manual/history"

    def get(path="", subject=SUBJECT):
        return browser.client.get(base + path, headers={"Authorization": f"Bearer {studio.manual_token(subject)}"})

    assert get().json() == {"items": [{"id": chat, "title": "Чат из Cleaner"}]}
    assert get(subject="2" * 32).json() == {"items": []}
    assert get(f"/{chat}", subject="2" * 32).status_code == 404
    assert get(f"/{foreign}").status_code == 404
    original, answer = get(f"/{chat}").json()["items"]
    assert original["text"] == "Почта test@example.org"
    assert original["sanitized"] == "Почта <EMAIL_1>"
    assert answer["text"] == "Ответ для test@example.org"
    assert answer["raw"] == "Ответ для <EMAIL_1>"


def test_studio_key_requires_an_enabled_studio_grant(tls_browser, studio, repo):
    b = tls_browser()
    assert login(b, studio).status_code == 200
    user = repo.user_by_login("studio-user")
    key = auth.new_api_key()
    repo.add_api_key(user.id, "synthetic", auth.token_hash(key), key[-4:])
    headers = {"X-Cleaner-Key": key}
    assert b.client.get("/api/v1/chats", headers=headers).status_code == 200
    assert repo.set_studio_access(OIDC.issuer, SUBJECT, False)
    assert b.client.get("/api/v1/chats", headers=headers).status_code == 401
    assert b.client.get("/agent/openai/v1/models", headers=headers).status_code == 401
    assert repo.set_studio_access(OIDC.issuer, SUBJECT, True)
    assert b.client.get("/api/v1/chats", headers=headers).status_code == 200


def test_workspace_preferences_and_logout_do_not_touch_standalone_session(tls_browser, repo):
    b = tls_browser()
    b.user("standalone")
    assert b.login("standalone").status_code == 303
    token = auth.new_token()
    digest = session_hash(token, workspace=True)
    repo.create_studio_session(OIDC.issuer, SUBJECT, "studio-user", digest, "csrf", ACCESS)
    b.client.cookies.set(WORKSPACE_COOKIE, token, domain="cleaner.example", path="/")

    frame = {"Sec-Fetch-Dest": "iframe"}
    response = b.client.get("/chats?kind=agent&lang=en", headers=frame)
    assert response.status_code == 200 and response.headers["content-language"] == "en"
    preferences = response.headers.get_list("set-cookie")
    assert {value.split("=", 1)[0] for value in preferences} == {
        "__Host-cleaner_workspace_language", "__Host-cleaner-workspace-chat-kind",
    }
    for value in preferences:
        assert {"httponly", "samesite=none", "secure", "partitioned", "path=/"} <= set(value.lower().split("; "))

    headers = {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin", "X-Cleaner-Workspace": "1"}
    logout = b.client.post("/logout", headers=headers, data={"csrf": "csrf"})
    assert logout.status_code == 303 and logout.headers["location"] == "/chats"
    assert "Partitioned" in logout.headers["set-cookie"] and "Max-Age=0" in logout.headers["set-cookie"]
    assert repo.session(digest) is None
    assert b.client.get("/chats", headers=frame).status_code == 401
    ordinary = b.get("/chats")
    assert ordinary.status_code == 200 and ordinary.headers["content-language"] == "ru"


def test_workspace_download_uses_the_partitioned_session(tls_browser, studio, repo, app):
    b = tls_browser()
    b.user("standalone")
    assert b.login("standalone").status_code == 303
    token = auth.new_token()
    owner = repo.create_studio_session(OIDC.issuer, SUBJECT, "studio-user", session_hash(token, workspace=True),
                                       "csrf", ACCESS)
    chat = repo.create_chat(owner, "Workspace")
    item = app.state.service.add_input(chat, owner, "Почта demo@example.org")
    b.client.cookies.set(WORKSPACE_COOKIE, token, domain="cleaner.example", path="/")
    path = f"/chats/{chat}/items/{item.id}"
    framed = b.client.get(path, headers={"Sec-Fetch-Dest": "iframe"})
    assert f'{path}/download?workspace_download=1' in framed.text
    headers = {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin"}
    downloaded = b.client.get(path + "/download?workspace_download=1", headers=headers)
    assert downloaded.status_code == 200 and downloaded.text == "Почта <EMAIL_1>"
    assert downloaded.headers["content-disposition"] == 'attachment; filename="cleaned-1.txt"'
    assert b.client.get(path + "/download", headers=headers).status_code == 404


@pytest.mark.parametrize("index,value", [(0, 1), (1, None), (2, []), (3, "bad"), (3, "2027-01-01")])
def test_invalid_sealed_flow_is_refused_before_exchange(tls_browser, studio, repo, clock, index, value):
    from cleaner.storage import crypto
    from cleaner.web.routes_studio import _FLOW_TIME, _aad

    b = tls_browser()
    state, nonce = begin(b)
    fields = [state, nonce, auth.new_token(), (clock.now() + _FLOW_TIME).isoformat()]
    fields[index] = value
    sealed = crypto.seal(repo.global_key, json.dumps(fields).encode(), _aad(OIDC))
    b.client.cookies.set(FLOW_COOKIE, base64.urlsafe_b64encode(sealed).decode(), domain="cleaner.example", path="/")
    assert b.get(CALLBACK, state=state, code=studio.code(nonce)).status_code == 403
    assert not studio.requests


def test_prepared_studio_sends_require_the_current_issuer(repo):
    from cleaner.integration import IntegrationService
    from cleaner.service import SendRefused

    uid = repo.studio_user(OIDC.issuer, SUBJECT, "studio-user")
    key = repo.add_api_key(uid, "test", "hash", "tail")
    service = IntegrationService(repo)
    for issuer in (None, "https://other.example", OIDC.issuer):
        service.studio_issuer = issuer
        if issuer == OIDC.issuer:
            assert service._require_active_key(key, uid).id == key
            service._require_active_sender(uid)
        else:
            with pytest.raises(SendRefused):
                service._require_active_key(key, uid)
            with pytest.raises(SendRefused):
                service._require_active_sender(uid)


def test_state_binding_expiry_and_replay(tls_browser, studio, repo, clock):
    b, stranger = tls_browser(), tls_browser()
    state, nonce = begin(b)
    code = studio.code(nonce)
    assert stranger.get(CALLBACK, state=state, code=code).status_code == 403
    assert b.get(CALLBACK, state="other", code=code).status_code == 403
    assert not studio.requests
    state, nonce = begin(b)
    clock.advance(minutes=10)
    assert b.get(CALLBACK, state=state, code=studio.code(nonce)).status_code == 403
    state, nonce = begin(b)
    previous = b.client.cookies.get(FLOW_COOKIE)
    assert b.get(CALLBACK, state=state, code=studio.code(nonce)).status_code == 200
    # A second valid code for the same authorization request can't create a second Cleaner session.
    b.client.cookies.set(FLOW_COOKIE, previous, domain="cleaner.example", path="/")
    assert b.get(CALLBACK, state=state, code=studio.code(nonce)).status_code == 403
    assert len(repo.sessions(repo.user_by_login("studio-user").id)) == 1


def test_matching_studio_login_has_a_separate_account(tls_browser, studio, repo):
    local, b = tls_browser(), tls_browser()
    user_id = local.user("studio-user", "admin")
    local.login("studio-user")
    chat_id = local.chat()
    assert login(b, studio).status_code == 200
    session = repo.session(auth.token_hash(b.client.cookies["cleaner_session"]))
    user = repo.user(session.user_id)
    assert user.id != user_id and user.auth_source == "studio" and user.role == "user"
    assert b.get(f"/chats/{chat_id}").status_code == 404
    assert local.get(f"/chats/{chat_id}").status_code == 200
    assert local.post(f"/settings/users/{user.id}/password", password="new-password").status_code == 403
    assert b.get("/account/password").status_code == 403
    assert not repo.create_session("fake-session", user.id, "csrf", "")


def test_deleted_studio_account_requires_explicit_reenable(tls_browser, studio, repo):
    admin, b = tls_browser(), tls_browser()
    admin.user("boss", "admin")
    admin.login("boss")
    assert login(b, studio).status_code == 200
    profile = repo.user_by_login("studio-user")
    assert admin.post(f"/settings/users/{profile.id}/disable", disabled="yes").status_code == 303
    assert login(b, studio).status_code == 403
    assert admin.post(f"/settings/users/{profile.id}/delete", confirm=profile.login).status_code == 303
    assert login(b, studio).status_code == 403
    assert repo.user(profile.id) is None and repo.user_by_login("studio-user") is None
    assert admin.post(f"/settings/users/studio/{SUBJECT}", enabled="yes").status_code == 303
    assert login(b, studio).status_code == 200
    assert repo.user_by_login("studio-user").id != profile.id


def test_recheck_fails_closed_and_discards_revoked_sessions(tls_browser, studio, repo, clock):
    b = tls_browser()
    assert login(b, studio).status_code == 200
    session = auth.token_hash(b.client.cookies["cleaner_session"])
    assert repo.studio_session(session).access_token_enc != ACCESS.encode()
    clock.advance(minutes=4)
    assert b.get("/").headers["location"] == "/chats"
    assert "/oidc/userinfo" not in studio.requests
    clock.advance(minutes=1)
    studio.status = studio_oidc.Unavailable()
    assert b.get("/").status_code == 503 and repo.session(session)
    assert studio.requests.count("/oidc/userinfo") == 1
    studio.status = None
    assert b.get("/").headers["location"] == "/chats"
    clock.advance(minutes=5)
    studio.status = studio_oidc.Refused()
    assert b.get("/").headers["location"] == "/login" and repo.session(session) is None


def test_local_logout_works_when_studio_is_unavailable(tls_browser, studio, repo, clock):
    b = tls_browser()
    assert login(b, studio).status_code == 200
    session = auth.token_hash(b.client.cookies["cleaner_session"])
    clock.advance(minutes=5)
    studio.status = studio_oidc.Unavailable()
    assert b.post("/logout").status_code == 403
    b.csrf = repo.session(session).csrf
    assert b.post("/logout").headers["location"] == "/login"
    assert repo.session(session) is None and "/oidc/userinfo" not in studio.requests


@pytest.mark.parametrize("claims", [{"aud": "other"}, {"iss": "https://untrusted.example"}, {"exp": 1},
                                    {"sub": "renamed-login"}, {"azp": "other"}, {"at_hash": "wrong-token"}])
def test_rejects_invalid_id_token_claims(tls_browser, studio, repo, claims):
    assert login(tls_browser(), studio, **claims).status_code == 403
    assert repo.user_by_login("studio-user") is None
