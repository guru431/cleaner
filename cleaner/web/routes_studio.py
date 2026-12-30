"""Вход в отдельную учётную запись Cleaner через подтверждение личности в Studio."""
import base64
import hmac
import json
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from cleaner.egress import studio_oidc
from cleaner.native import rust
from cleaner.service import STUDIO_MANUAL
from cleaner.storage import crypto
from cleaner.web import auth, routes_auth
from cleaner.web.deps import WORKSPACE_COOKIE, Viewer, get_admin, get_form, is_workspace, page, repo_of, session_hash
from cleaner.web.routes_api import StudioBody

router = APIRouter()
_FLOW_COOKIE = "__Host-cleaner_studio_login"
_FLOW_TIME = timedelta(minutes=10)


def _provider(request: Request) -> studio_oidc.StudioOIDC:
    oidc = request.app.state.studio_oidc
    if oidc is None:
        raise HTTPException(404)
    return oidc


class WorkspaceGrant(StudioBody):
    grant: str
    chat: str = ""


@router.get("/studio/workspace")
def workspace(request: Request) -> Response:
    if request.headers.get("sec-fetch-dest") != "iframe":
        raise HTTPException(404)
    return page(request, "studio_workspace.html", None, studio_origin=_provider(request).issuer)


@router.post("/studio/workspace")
def workspace_session(request: Request, body: WorkspaceGrant) -> Response:
    oidc = _provider(request)
    if not is_workspace(request) or request.headers.get("sec-fetch-dest") != "empty":
        raise HTTPException(403)
    throttle = request.app.state.workspace_throttle
    address = request.client.host if request.client else ""
    if wait := throttle.attempt(address):
        raise HTTPException(429, headers={"Retry-After": str(int(wait) + 1)})
    try:
        identity = oidc.workspace_identity(body.grant)
    except studio_oidc.Refused:
        raise HTTPException(403, "Studio не подтвердила вход в Cleaner") from None
    except studio_oidc.Unavailable:
        throttle.cancel(address)
        raise HTTPException(503, "Studio пока недоступна для входа") from None
    throttle.succeeded(address)
    repo = repo_of(request)
    login = identity.login if studio_oidc.PROFILE_LOGIN.fullmatch(identity.login) else ""
    routes_auth._drop_expired(request)
    token = request.cookies.get(WORKSPACE_COOKIE, "")
    token_hash = session_hash(token, workspace=True) if token else ""
    existing = repo.session(token_hash) if token else None
    studio = repo.studio_session(token_hash) if existing else None
    user_id = repo.studio_user(oidc.issuer, identity.subject, login)
    if user_id is None:
        raise HTTPException(403, "Доступ к Cleaner для этой учётной записи Studio отключён")
    reused = (existing and existing.user_id == user_id and studio and studio.issuer == oidc.issuer
              and studio.subject == identity.subject
              and hmac.compare_digest(repo.studio_session_token(token_hash, studio), identity.access_token)
              and repo.checked_studio_session(token_hash))
    if not reused:
        token, csrf = auth.new_token(), auth.new_token()
        if not repo.create_studio_session(oidc.issuer, identity.subject, login, session_hash(token, workspace=True), csrf,
                                          identity.access_token):
            raise HTTPException(403, "Доступ к Cleaner для этой учётной записи Studio отключён")
        if existing:
            repo.delete_session(token_hash)
        repo.audit("login", user_id, via="studio")
    target = "/chats"
    if len(body.chat) == 32 and all(c in "0123456789abcdef" for c in body.chat):
        chat = repo.chat(body.chat)
        if chat and chat.user_id == user_id and chat.kind in ("chat", "agent", STUDIO_MANUAL):
            target += f"/{chat.id}"
    response = JSONResponse({"target": target})
    auth.set_workspace_cookie(response, WORKSPACE_COOKIE, token)
    return response


def _aad(oidc: studio_oidc.StudioOIDC) -> str:
    return f"studio_login:{oidc.issuer}:{oidc.redirect_uri}"


@router.get("/login/studio")
def login(request: Request) -> Response:
    oidc = _provider(request)
    state, nonce, verifier = auth.new_token(), auth.new_token(), auth.new_token()
    expiry = request.app.state.clock.now() + _FLOW_TIME
    flow = json.dumps([state, nonce, verifier, expiry.isoformat(timespec="seconds")]).encode()
    sealed = crypto.seal(repo_of(request).global_key, flow, _aad(oidc))
    response = RedirectResponse(oidc.authorize(state, nonce, verifier), status_code=303)
    response.set_cookie(_FLOW_COOKIE, base64.urlsafe_b64encode(sealed).decode("ascii"),
                        max_age=int(_FLOW_TIME.total_seconds()), httponly=True, samesite="lax", secure=True,
                        path="/")
    return response


def _failed(request: Request, status: int, message: str) -> Response:
    return routes_auth._login_page(request, auth.new_token(), status, message)


def _unpack(request: Request, oidc: studio_oidc.StudioOIDC, now: datetime) -> tuple[str, str, str, str, str]:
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
        if rust is not None:
            state, nonce, verifier, expiry = rust.studio_flow(flow, codes[0])
        else:
            fields = json.loads(flow)
            if not isinstance(fields, list) or not all(isinstance(value, str) for value in fields):
                raise studio_oidc.Refused()
            state, nonce, verifier, expiry, *legacy = fields
            # Прежняя cookie входа содержала пустое пятое поле. Продолжения старой привязки прекращаются.
            if (legacy not in ([], [""]) or not studio_oidc.TOKEN.fullmatch(codes[0])
                    or not all(studio_oidc.TOKEN.fullmatch(value) for value in (state, nonce, verifier))):
                raise studio_oidc.Refused()
        if datetime.fromisoformat(expiry) <= now:
            raise studio_oidc.Refused()
    except (crypto.CryptoError, ValueError, TypeError):
        raise studio_oidc.Refused() from None
    if not hmac.compare_digest(states[0].encode(), state.encode()):
        raise studio_oidc.Refused()
    return codes[0], state, nonce, verifier, expiry


def _finish(request: Request, oidc: studio_oidc.StudioOIDC) -> Response:
    repo = repo_of(request)
    now = request.app.state.clock.now()
    code, state, nonce, verifier, expiry = _unpack(request, oidc, now)
    identity = oidc.exchange(code, verifier, nonce, now)
    if not repo.consume_studio_flow(auth.token_hash(state), expiry):
        raise studio_oidc.Refused()
    token, csrf = auth.new_token(), auth.new_token()
    login = identity.login if studio_oidc.PROFILE_LOGIN.fullmatch(identity.login) else ""
    user_id = repo.create_studio_session(oidc.issuer, identity.subject, login, auth.token_hash(token), csrf,
                                         identity.access_token)
    if user_id is None:
        return _failed(request, 403, "Доступ к Cleaner для этой учётной записи Студии отключён.")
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
        response = _failed(request, 403, "Не удалось завершить вход через Студию. Начните вход заново.")
    except studio_oidc.Unavailable:
        response = _failed(request, 503, "Студия пока недоступна для входа. Попробуйте ещё раз.")
    response.delete_cookie(_FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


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
