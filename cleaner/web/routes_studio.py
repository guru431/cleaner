"""Вход в отдельную учётную запись Cleaner через подтверждение личности в Studio."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from cleaner.egress import studio_oidc
from cleaner.native import rust
from cleaner.web import auth, routes_auth
from cleaner.web.deps import SESSION_LIMITS, WORKSPACE_COOKIE, Viewer, get_admin, get_form, page, repo_of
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
    token, target = rust.workspace_login(request, _provider(request), body.grant, WORKSPACE_COOKIE,
                                         body.chat, SESSION_LIMITS)
    response = JSONResponse({"target": target})
    auth.set_workspace_cookie(response, WORKSPACE_COOKIE, token)
    return response


_aad = rust.studio_aad


@router.get("/login/studio")
def login(request: Request) -> Response:
    target, cookie = rust.studio_login(request.app.state, _provider(request), _FLOW_TIME)
    response = RedirectResponse(target, status_code=303)
    response.set_cookie(_FLOW_COOKIE, cookie,
                        max_age=int(_FLOW_TIME.total_seconds()), httponly=True, samesite="lax", secure=True,
                        path="/")
    return response


def _failed(request: Request, status: int, message: str) -> Response:
    return routes_auth._login_page(request, auth.new_token(), status, message)


def _finish(request: Request, oidc: studio_oidc.StudioOIDC) -> Response:
    token = rust.studio_callback(request, oidc, _FLOW_COOKIE, SESSION_LIMITS)
    if token is None:
        return _failed(request, 403, "Доступ к Cleaner для этой учётной записи Студии отключён.")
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
    rust.change_studio_access(repo, oidc.issuer, subject, form.get("enabled"), viewer.user.id)
    return RedirectResponse("/settings/users", status_code=303)
