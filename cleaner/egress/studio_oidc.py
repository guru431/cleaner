"""HTTPS-вход через зарегистрированный экземпляр Studio."""
from __future__ import annotations

import hmac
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
        config = rust.oidc_config(os.environ)
        if config is None:
            return None
        issuer, redirect, secret, ca = config
        try:
            tls = ssl.create_default_context(cafile=ca) if ca else True
        except (OSError, ValueError):
            raise ValueError(f"не удалось загрузить сертификат {CA_ENV}") from None
        return cls(issuer, redirect, secret, tls)

    def authorize(self, state: str, nonce: str, verifier: str) -> str:
        return rust.oidc_authorize(self, state, nonce, verifier)

    def _request(self, method: str, path: str, **options: object) -> dict:
        return rust.oidc_request(self, method, path, options)

    def _http(self, method: str, url: str, options: dict, started: float) -> dict:
        with httpx.Client(verify=self.tls, timeout=3.0, trust_env=False, follow_redirects=False) as client:
            with client.stream(method, url, **options) as response:
                return rust.oidc_response(response, started, self.monotonic)

    def _verify_id_token(self, token: str, jwk: dict) -> dict:
        key = jwt.PyJWK.from_dict(jwk, algorithm="RS256").key
        return jwt.decode(token, key, **rust.oidc_verification(self, key.key_size))

    def exchange(self, code: str, verifier: str, nonce: str, now: datetime) -> Identity:
        return rust.oidc_exchange(self, code, verifier, nonce, now.timestamp())

    def check(self, subject: str, token: str) -> None:
        rust.oidc_check(self, subject, token)

    def workspace_identity(self, grant: str) -> Identity:
        return rust.oidc_redeem(self, grant, True)

    def manual_identity(self, bearer: str) -> tuple[str, str]:
        """Redeem a one-time token on the registered issuer, after checking its server proof."""
        return rust.oidc_redeem(self, bearer, False)
