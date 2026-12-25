"""HTTPS-вход через зарегистрированный экземпляр Studio."""
from __future__ import annotations

import base64
import hashlib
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
_MANUAL = re.compile(r"(sm1_[A-Za-z0-9_-]{43})\.([a-f0-9]{64})")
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
        return bool(url.hostname and url.scheme == "https" and url.path == path and url.port != 0
                    and url.username is None and not url.query and not url.fragment
                    and not re.search(r"[\s\\?#;,]", value) and httpx.URL(value).host)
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
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
        return self.issuer + "/oidc/authorize?" + urlencode({
            "response_type": "code", "scope": "openid", "client_id": CLIENT_ID, "redirect_uri": self.redirect_uri,
            "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256",
        })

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
        access, token = tokens.get("access_token"), tokens.get("id_token")
        if (not isinstance(access, str) or not TOKEN.fullmatch(access) or not isinstance(token, str)
                or not isinstance(tokens.get("token_type"), str) or tokens["token_type"].lower() != "bearer"):
            raise Refused()
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not header.get("kid") or "crit" in header:
                raise Refused()
            keys = self._request("GET", "/oidc/jwks").get("keys")
            keys = [key for key in keys if isinstance(key, dict) and key.get("kid") == header["kid"]
                    and key.get("kty") == "RSA" and key.get("use", "sig") == "sig"
                    and key.get("alg", "RS256") == "RS256"] if isinstance(keys, list) else []
            if len(keys) != 1:
                raise Refused()
            key = jwt.PyJWK.from_dict(keys[0], algorithm="RS256").key
            if key.key_size not in {2048, 3072, 4096}:
                raise Refused()
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=self.issuer, options={
                "require": ["exp", "iat", "sub", "nonce", "at_hash"], "strict_aud": True,
                "verify_exp": False, "verify_iat": False, "verify_nbf": False,
            })
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise Refused() from None
        # Часы те же, что у локальных сессий. Studio выдаёт короткий ID token для одного входа.
        issued, expires = claims["iat"], claims["exp"]
        subject, echoed = claims["sub"], claims["nonce"]
        access_hash = base64.urlsafe_b64encode(hashlib.sha256(access.encode("ascii")).digest()[:16]).decode().rstrip("=")
        if (type(issued) is not int or type(expires) is not int or not issued < expires <= issued + 300
                or issued > now.timestamp() + 30 or expires <= now.timestamp() - 30
                or not isinstance(echoed, str) or not hmac.compare_digest(echoed.encode(), nonce.encode())
                or not isinstance(subject, str) or not SUBJECT.fullmatch(subject)
                or claims["at_hash"] != access_hash or claims.get("azp", CLIENT_ID) != CLIENT_ID or "nbf" in claims):
            raise Refused()
        login = claims.get("preferred_username")
        return Identity(subject, login if isinstance(login, str) else "", access)

    def check(self, subject: str, token: str) -> None:
        if self._request("GET", "/oidc/userinfo", headers={"Authorization": f"Bearer {token}"}).get("sub") != subject:
            raise Refused()

    def workspace_identity(self, grant: str) -> Identity:
        if not re.fullmatch(r"sw1_[A-Za-z0-9_-]{43}", grant):
            raise Refused()
        identity = self._request("POST", "/oidc/workspace-token", auth=(CLIENT_ID, self.client_secret),
                                 json={"token": grant})
        subject, login, access = (identity.get(key) for key in ("sub", "preferred_username", "access_token"))
        if (not isinstance(subject, str) or not SUBJECT.fullmatch(subject)
                or not isinstance(access, str) or not TOKEN.fullmatch(access)):
            raise Refused()
        return Identity(subject, login if isinstance(login, str) else "", access)

    def manual_identity(self, bearer: str) -> tuple[str, str]:
        """Redeem a one-time token on the registered issuer, after checking its server proof."""
        match = _MANUAL.fullmatch(bearer)
        if match is None:
            raise Refused()
        token, proof = match.groups()
        expected = hmac.new(self.client_secret.encode("ascii"), token.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(proof, expected):
            raise Refused()
        identity = self._request("POST", "/oidc/manual-userinfo", auth=(CLIENT_ID, self.client_secret),
                                 json={"token": token})
        subject, login = identity.get("sub"), identity.get("preferred_username")
        if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
            raise Refused()
        return subject, login if isinstance(login, str) else ""
