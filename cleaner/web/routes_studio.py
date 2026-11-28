"""Вход через Studio и привязка уже существующей локальной учётной записи."""
from __future__ import annotations

import base64
import hmac
import json
import re
import sqlite3
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.egress import studio_oidc
from cleaner.storage import crypto
from cleaner.web import auth, routes_auth
from cleaner.web.deps import IDLE, MAX_AGE, Viewer, get_admin, get_form, get_viewer, page, repo_of

router = APIRouter()
_FLOW_COOKIE = "__Host-cleaner_studio_login"
_FLOW_TIME = timedelta(minutes=10)
_LOGIN = re.compile(r"[a-z0-9._-]{2,32}")


def _provider(request: Request) -> studio_oidc.StudioOIDC:
    oidc = request.app.state.studio_oidc
    if oidc is None:
        raise HTTPException(404)
    return oidc


def _aad(oidc: studio_oidc.StudioOIDC) -> str:
    return f"studio_login:{oidc.issuer}:{oidc.redirect_uri}"


def _start(request: Request, oidc: studio_oidc.StudioOIDC, local_session: str = "") -> Response:
    state, nonce, verifier = auth.new_token(), auth.new_token(), auth.new_token()
    expiry = request.app.state.clock.now() + _FLOW_TIME
    flow = json.dumps([state, nonce, verifier, expiry.isoformat(timespec="seconds"), local_session]).encode()
    sealed = crypto.seal(repo_of(request).global_key, flow, _aad(oidc))
    url = oidc.authorize(state, nonce, verifier)
    # После POST отдаём страницу: браузеры могут применить form-action 'self' и к адресу перенаправления.
    response = (page(request, "studio_redirect.html", None, target=url, label="Перейти в Студию") if local_session
                else RedirectResponse(url, status_code=303))
    response.set_cookie(_FLOW_COOKIE, base64.urlsafe_b64encode(sealed).decode("ascii"),
                        max_age=int(_FLOW_TIME.total_seconds()), httponly=True, samesite="lax", secure=True,
                        path="/")
    return response


@router.get("/login/studio")
def login(request: Request) -> Response:
    return _start(request, _provider(request))


@router.post("/account/sessions/studio")
def link(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    oidc, repo = _provider(request), repo_of(request)
    binding = repo.studio_binding(oidc.issuer, viewer.user.id)
    if not binding or binding.linked or not binding.enabled or repo.studio_session(viewer.session.token_hash):
        raise HTTPException(403, "Для этой учётной записи нет ожидающей привязки к Студии")
    return _start(request, oidc, viewer.session.token_hash)


def _failed(request: Request, status: int, message: str) -> Response:
    return routes_auth._login_page(request, auth.new_token(), status, message)


def _unpack(request: Request, oidc: studio_oidc.StudioOIDC, now: datetime) -> tuple[str, str, str, str, str, str]:
    cookie = request.cookies.get(_FLOW_COOKIE, "")
    if len(cookie) > 1024 or len(request.scope["query_string"]) > 2048:
        raise studio_oidc.Refused()
    query = request.query_params
    states, codes = query.getlist("state"), query.getlist("code")
    if len(states) != 1 or len(codes) != 1 or "error" in query:
        raise studio_oidc.Refused()
    try:
        encrypted = base64.b64decode(cookie, altchars=b"-_", validate=True)
        flow = crypto.unseal(repo_of(request).global_key, encrypted, _aad(oidc))
        state, nonce, verifier, expiry, local_session = json.loads(flow)
    except (crypto.CryptoError, ValueError, TypeError):
        raise studio_oidc.Refused() from None
    if (not studio_oidc.TOKEN.fullmatch(codes[0]) or not hmac.compare_digest(states[0].encode(), state.encode())
            or datetime.fromisoformat(expiry) <= now):
        raise studio_oidc.Refused()
    return codes[0], state, nonce, verifier, expiry, local_session


def _finish(request: Request, oidc: studio_oidc.StudioOIDC) -> Response:
    repo = repo_of(request)
    now = request.app.state.clock.now()
    code, state, nonce, verifier, expiry, local_session = _unpack(request, oidc, now)
    identity = oidc.exchange(code, verifier, nonce, now)
    if not repo.consume_studio_flow(auth.token_hash(state), expiry):
        raise studio_oidc.Refused()
    if local_session:
        now = request.app.state.clock.now()
        user_id = repo.link_studio_access(oidc.issuer, identity.subject, local_session,
                                          (now - IDLE).isoformat(timespec="seconds"),
                                          (now - MAX_AGE).isoformat(timespec="seconds"))
        if user_id is None:
            raise studio_oidc.Refused()
        repo.audit("studio_linked", user_id)
        return page(request, "studio_redirect.html", None, target="/account/sessions", label="Вернуться к сессиям")

    token, csrf = auth.new_token(), auth.new_token()
    login = identity.login if _LOGIN.fullmatch(identity.login) else ""
    user_id = repo.create_studio_session(oidc.issuer, identity.subject, login, auth.token_hash(token), csrf,
                                         identity.access_token)
    if user_id is None:
        raise studio_oidc.Refused()
    routes_auth._drop_expired(request)
    repo.audit("login", user_id, via="studio")
    # Новый документ завершает переход с другого сайта. После него браузер отправит строгую cookie Cleaner.
    response = page(request, "studio_redirect.html", None, target="/chats", label="Открыть Cleaner")
    routes_auth._set_session_cookie(request, response, token)
    return response


@router.get(studio_oidc.CALLBACK_PATH)
def callback(request: Request) -> Response:
    oidc = _provider(request)
    try:
        response = _finish(request, oidc)
    except studio_oidc.Refused:
        response = _failed(request, 403, "Вход через Студию не подтверждён. Проверьте доступ или начните вход заново.")
    except studio_oidc.Unavailable:
        response = _failed(request, 503, "Студия пока недоступна для входа. Попробуйте ещё раз.")
    response.delete_cookie(_FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


@router.post("/settings/users/studio")
def grant(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    oidc, repo = _provider(request), repo_of(request)
    subject, user_id = form.get("subject", "").strip().lower(), form.get("user_id") or None
    if not studio_oidc.SUBJECT.fullmatch(subject):
        raise HTTPException(400, "Скопируйте идентификатор входа из списка пользователей Студии")
    try:
        repo.grant_studio_access(oidc.issuer, subject, user_id)
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Разрешение уже существует или профиль Cleaner недоступен") from None
    repo.audit("studio_access_granted", viewer.user.id)
    return RedirectResponse("/settings/users", status_code=303)


@router.post("/settings/users/studio/{subject}")
def change(request: Request, subject: str, form: dict[str, str] = Depends(get_form),
           viewer: Viewer = Depends(get_admin)) -> Response:
    oidc, repo = _provider(request), repo_of(request)
    enabled = form.get("enabled")
    if not studio_oidc.SUBJECT.fullmatch(subject) or enabled not in {"yes", "no"}:
        raise HTTPException(400, "Неверное изменение доступа через Студию")
    if not repo.set_studio_access(oidc.issuer, subject, enabled == "yes"):
        raise HTTPException(404, "Разрешение на вход не найдено")
    repo.audit("studio_access_granted" if enabled == "yes" else "studio_access_revoked", viewer.user.id)
    return RedirectResponse("/settings/users", status_code=303)
