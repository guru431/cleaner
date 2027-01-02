"""Вход в отдельную учётную запись Cleaner через подтверждение личности в Studio."""
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from cleaner.egress import studio_oidc
from cleaner.native import rust
from cleaner.web.deps import SESSION_LIMITS, Viewer, get_admin, get_form
from cleaner.web.routes_api import StudioBody

router = APIRouter()
_FLOW_TIME = timedelta(minutes=10)


class WorkspaceGrant(StudioBody):
    grant: str
    chat: str = ""


@router.get("/studio/workspace")
def workspace(request: Request) -> Response:
    return rust.studio_workspace(request)


@router.post("/studio/workspace")
def workspace_session(request: Request, body: WorkspaceGrant) -> Response:
    return rust.enter_workspace(request, body.grant, body.chat, SESSION_LIMITS)


_aad = rust.studio_aad


@router.get("/login/studio")
def login(request: Request) -> Response:
    return rust.begin_studio(request, _FLOW_TIME)


@router.get(studio_oidc.CALLBACK_PATH)
def callback(request: Request) -> Response:
    return rust.finish_studio(request, SESSION_LIMITS)


@router.post("/settings/users/studio/{subject}")
def change(request: Request, subject: str, form: dict[str, str] = Depends(get_form),
           viewer: Viewer = Depends(get_admin)) -> Response:
    return rust.studio_access_response(request, subject, form.get("enabled"), viewer.user.id)
