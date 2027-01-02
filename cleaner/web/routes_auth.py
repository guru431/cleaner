"""Вход и выход."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from cleaner.native import rust
from cleaner.storage.repo import Session
from cleaner.web import auth
from cleaner.web.deps import SESSION_COOKIES, SESSION_LIMITS, Viewer, get_form, get_viewer, page, session_form

router = APIRouter()


@router.get("/login")
def login_form(request: Request) -> Response:
    return rust.login_form(request)


async def _login_fields(request: Request) -> dict[str, str]:
    async with request.form(max_files=0) as form:
        return rust.form_strings(form, None)


# async: место для Argon2 (десятки миллисекунд и 64 МБ на попытку) вход ждёт в цикле событий и не держит
# поток общего пула, которым обслуживаются все страницы (auth.check_password). Таблица неудач и база —
# в пуле потоков, как у обычных маршрутов: цикл событий не должен ждать их замков.
@router.post("/login")
async def login(request: Request, form: dict[str, str] = Depends(_login_fields)) -> Response:
    attempt = await run_in_threadpool(rust.begin_login, request, form)
    if not isinstance(attempt, rust.LoginAttempt):
        return attempt
    try:
        verified = await auth.check_password(attempt.password_hash, form.get("password", ""))
    except auth.Busy:
        verified = None  # пароль не проверялся, попытка снимается со счёта
    return await run_in_threadpool(attempt.finish, request, verified, SESSION_LIMITS)


async def _logout_session(request: Request) -> Session | None:
    """Завершить свою сессию можно и во время недоступности Студии."""
    session = await run_in_threadpool(rust.logout_session, request, SESSION_COOKIES)
    if session is not None:
        await session_form(request, session.csrf)
    return session


@router.post("/logout")
def logout(request: Request, session: Session | None = Depends(_logout_session)) -> Response:
    return rust.logout_response(request, session)


@router.get("/")
def home(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    return rust.home_response(request)


# --- своя учётная запись: сессии и пароль ------------------------------------------------

@router.get("/account/sessions")
def sessions(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Свои действующие сессии: начало, последнее действие и когда истечёт. Адресов и браузеров сессия не хранит."""
    return page(request, "account_sessions.html", viewer, **rust.account_sessions(request.app.state, viewer, SESSION_LIMITS))


@router.post("/account/sessions/logout-all")
def logout_all(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Выйти на всех устройствах — и на этом тоже. В событии — число действовавших сессий."""
    return rust.logout_everywhere(request, viewer.user.id, SESSION_LIMITS)


@router.get("/account/password")
def password_form(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    return rust.begin_password_change(request, viewer, None)


# async, как вход: текущий пароль проверяется в пуле Argon2, место ждётся в цикле событий (auth.check_password).
# Неверный текущий пароль — неудача входа этого логина: перебор пароля из чужой открытой сессии упирается в ту же паузу.
@router.post("/account/password")
async def change_own_password(
    request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer),
) -> Response:
    response = await run_in_threadpool(rust.begin_password_change, request, viewer, form)
    if response is not None:
        return response
    try:
        verified = await auth.check_password(viewer.user.password_hash, form.get("current", ""))
    except auth.Busy:
        verified = None
    hashed = await auth.new_password_hash(form["password"]) if verified else ""
    return await run_in_threadpool(rust.finish_password_change, request, viewer, verified, hashed, SESSION_LIMITS)
