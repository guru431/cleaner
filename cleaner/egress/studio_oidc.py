"""HTTPS-вход через зарегистрированный экземпляр Studio."""
from __future__ import annotations

import hmac
import json
import os
import re
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from threading import BoundedSemaphore
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from cleaner.native import rust

ISSUER_ENV = "CLEANER_STUDIO_OIDC_ISSUER"
REDIRECT_ENV = "CLEANER_STUDIO_OIDC_REDIRECT_URI"
SECRET_ENV = "CLEANER_STUDIO_OIDC_CLIENT_SECRET"
CA_ENV = "CLEANER_STUDIO_OIDC_CA"
CLIENT_ID = "cleaner"
CALLBACK_PATH = "/login/studio/callback"
SUBJECT = re.compile(r"[0-9a-f]{32}")
PROFILE_LOGIN = re.compile(r"[a-z0-9._-]{2,32}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
MANUAL_PREFIX = "sm1_"
RECHECK = timedelta(minutes=5)
_REMOTE_SLOTS = BoundedSemaphore(4)
_WORKSPACE_SLOTS = BoundedSemaphore(2)


class Refused(Exception):
    """Studio не подтвердила вход или отозвала доступ."""


class Unavailable(Exception):
    """Временный отказ связи. Доступ до повторной проверки закрыт."""


@dataclass(frozen=True)
class Identity:
    subject: str
    login: str
    access_token: str = field(repr=False)


def _https(value: str, path: str) -> bool:
    try:
        url = urlsplit(value)
        return rust.oidc_https(value, path, url, httpx.URL(value).host)
    except (ValueError, httpx.InvalidURL):
        return False


@dataclass(frozen=True)
class StudioOIDC:
    issuer: str
    redirect_uri: str
    client_secret: str = field(repr=False)
    tls: ssl.SSLContext | bool = True
    monotonic: Callable[[], float] = field(default=time.monotonic, repr=False)

    @classmethod
    def from_env(cls) -> StudioOIDC | None:
        issuer = os.environ.get(ISSUER_ENV, "").rstrip("/")
        redirect = os.environ.get(REDIRECT_ENV, "")
        secret = os.environ.get(SECRET_ENV, "")
        ca = os.environ.get(CA_ENV, "")
        if not any((issuer, redirect, secret, ca)):
            return None
        if not _https(issuer, "") or not _https(redirect, CALLBACK_PATH) or not TOKEN.fullmatch(secret):
            raise ValueError(f"укажите HTTPS-адреса {ISSUER_ENV}, {REDIRECT_ENV} и секрет {SECRET_ENV}")
        try:
            tls = ssl.create_default_context(cafile=ca) if ca else True
        except (OSError, ValueError):
            raise ValueError(f"не удалось загрузить сертификат {CA_ENV}") from None
        return cls(issuer, redirect, secret, tls)

    def authorize(self, state: str, nonce: str, verifier: str) -> str:
        params = rust.oidc_authorization(CLIENT_ID, self.redirect_uri, state, nonce, verifier.encode("ascii"))
        return self.issuer + "/oidc/authorize?" + urlencode(params)

    def _request(self, method: str, path: str, **options: object) -> dict:
        slots = _WORKSPACE_SLOTS if path == "/oidc/workspace-token" else _REMOTE_SLOTS
        if not slots.acquire(blocking=False):
            raise Unavailable()
        try:
            started = self.monotonic()
            with httpx.Client(verify=self.tls, timeout=3.0, trust_env=False, follow_redirects=False) as client:
                with client.stream(method, self.issuer + path, **options) as response:
                    if response.status_code in {400, 401, 403}:
                        raise Refused()
                    if response.status_code != 200:
                        raise Unavailable()
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body) > 16_384 or self.monotonic() - started > 5:
                            raise Unavailable()
            payload = json.loads(body)
        except (httpx.HTTPError, OSError, ValueError):
            raise Unavailable() from None
        finally:
            slots.release()
        if not isinstance(payload, dict):
            raise Unavailable()
        return payload

    def exchange(self, code: str, verifier: str, nonce: str, now: datetime) -> Identity:
        tokens = self._request("POST", "/oidc/token", auth=(CLIENT_ID, self.client_secret), data={
            "code": code, "grant_type": "authorization_code", "redirect_uri": self.redirect_uri, "code_verifier": verifier,
        })
        try:
            access, token = rust.oidc_tokens(tokens, TOKEN)
            kid = rust.oidc_kid(jwt.get_unverified_header(token))
            jwk = rust.oidc_key(self._request("GET", "/oidc/jwks"), kid)
            key = jwt.PyJWK.from_dict(jwk, algorithm="RS256").key
            if key.key_size not in {2048, 3072, 4096}:
                raise Refused()
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=self.issuer, options={
                "require": ["exp", "iat", "sub", "nonce", "at_hash"], "strict_aud": True,
                "verify_exp": False, "verify_iat": False, "verify_nbf": False,
            })
            # Время то же, что у сессий Cleaner. Проверка привязки — после подписи, issuer и audience.
            rust.oidc_claims(claims, now.timestamp(), nonce.encode(), access.encode("ascii"), CLIENT_ID, hmac.compare_digest)
            subject, login = rust.oidc_identity(claims, SUBJECT, None)
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise Refused() from None
        return Identity(subject, login, access)

    def check(self, subject: str, token: str) -> None:
        if self._request("GET", "/oidc/userinfo", headers={"Authorization": f"Bearer {token}"}).get("sub") != subject:
            raise Refused()

    def workspace_identity(self, grant: str) -> Identity:
        if not rust.oidc_workspace(grant):
            raise Refused()
        identity = self._request("POST", "/oidc/workspace-token", auth=(CLIENT_ID, self.client_secret),
                                 json={"token": grant})
        try:
            subject, login = rust.oidc_identity(identity, SUBJECT, TOKEN)
        except ValueError:
            raise Refused() from None
        return Identity(subject, login, identity["access_token"])

    def manual_identity(self, bearer: str) -> tuple[str, str]:
        """Redeem a one-time token on the registered issuer, after checking its server proof."""
        token = rust.oidc_manual(bearer, self.client_secret.encode("ascii"), MANUAL_PREFIX)
        if token is None:
            raise Refused()
        identity = self._request("POST", "/oidc/manual-userinfo", auth=(CLIENT_ID, self.client_secret),
                                 json={"token": token})
        try:
            return rust.oidc_identity(identity, SUBJECT, None)
        except ValueError:
            raise Refused() from None
