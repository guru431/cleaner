"""Вход и выход."""
import math
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from cleaner.native import rust
from cleaner.storage.repo import ApiKey, Session, User
from cleaner.web import auth
from cleaner.web.deps import (
    IDLE, MAX_AGE, SESSION_COOKIE, SESSION_LIMITS, WORKSPACE_COOKIE, Viewer, get_form, get_viewer, is_workspace,
    page, repo_of, session_form,
    session_hash,
)
from cleaner.web.i18n import for_request, requested_language

router = APIRouter()
LOGIN_COOKIE = "cleaner_login"      # токен формы входа: сессии ещё нет, проверяем двойной отправкой


def _retry_error(request: Request, wait: float) -> str:
    seconds = math.ceil(wait)
    message = "Слишком много попыток. Повторите через {seconds} секунду" if seconds == 1 else (
        "Слишком много попыток. Повторите через {seconds} с"
    )
    return for_request(request)(message, seconds=seconds)


def _login_page(request: Request, token: str, status_code: int = 200, error: str = "") -> Response:
    response = page(request, "login.html", None, status_code=status_code, login_csrf=token, error=error,
                    studio_login=request.app.state.studio_oidc is not None)
    response.set_cookie(
        LOGIN_COOKIE, token, httponly=True, samesite="strict", secure=request.app.state.secure_cookies, path="/login"
    )
    return response


@router.get("/login")
def login_form(request: Request) -> Response:
    return _login_page(request, auth.new_token())


async def _login_fields(request: Request) -> dict[str, str]:
    async with request.form(max_files=0) as form:
        return rust.form_strings(form, None)


# async: место для Argon2 (десятки миллисекунд и 64 МБ на попытку) вход ждёт в цикле событий и не держит
# поток общего пула, которым обслуживаются все страницы (auth.check_password). Таблица неудач и база —
# в пуле потоков, как у обычных маршрутов: цикл событий не должен ждать их замков.
@router.post("/login")
async def login(request: Request, form: dict[str, str] = Depends(_login_fields)) -> Response:
    expected = request.cookies.get(LOGIN_COOKIE, "")
    fields = rust.login_fields(form, expected)
    if fields is None:
        return _login_page(request, auth.new_token(), 403, "Форма устарела — попробуйте ещё раз")
    name, raw_name = fields
    wait, user = await run_in_threadpool(_account, request, name, raw_name)
    if wait:
        error = _retry_error(request, wait)
        return _login_page(request, expected, 429, error)
    try:
        password_ok = await auth.check_password(user.password_hash if user else None, str(form.get("password", "")))
    except auth.Busy:                   # пароль не проверялся: это не неудачная попытка
        await run_in_threadpool(request.app.state.throttle.cancel, name)
        return _login_page(request, expected, 503, "Сервер занят проверкой других входов — попробуйте позже")
    return await run_in_threadpool(_logged_in, request, expected, name, user, password_ok)


def _account(request: Request, name: str, raw_name: str) -> tuple[float, User | None]:
    """Пауза логина после неудач, а без паузы — попытка в счёт паузы (Throttle.attempt) и учётная запись."""
    return rust.login_account(request.app.state, name, raw_name)


def _logged_in(request: Request, expected: str, name: str, user: User | None, password_ok: bool) -> Response:
    """Итог проверки: неудача (уже в счёте паузы) идёт в журнал, успех снимает счёт и открывает сессию.

    user — снимок до проверки пароля: пока она шла, пароль могли сменить, а учётную запись — отключить. Сессия
    открывается, только если проверенный хэш всё ещё действует (create_session); нет — проверенный пароль
    уже не тот, и это та же неудача."""
    token, csrf = auth.new_token(), auth.new_token()
    if not rust.accept_login(request.app.state, name, user, password_ok, token, csrf, SESSION_LIMITS):
        return _login_page(request, expected, 401, "Неверный логин или пароль")
    response = RedirectResponse("/", status_code=303)
    _set_session_cookie(request, response, token)
    return response


def _set_session_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, samesite="strict", secure=request.app.state.secure_cookies, path="/"
    )
    response.delete_cookie(LOGIN_COOKIE, path="/login")


async def _logout_session(request: Request) -> Session | None:
    """Завершить свою сессию можно и во время недоступности Студии."""
    framed = is_workspace(request)
    key = WORKSPACE_COOKIE if framed else SESSION_COOKIE
    token = request.cookies.get(key, "")
    session = await run_in_threadpool(repo_of(request).session, session_hash(token, workspace=framed)) if token else None
    if session is not None:
        await session_form(request, session.csrf)
    return session


@router.post("/logout")
def logout(request: Request, session: Session | None = Depends(_logout_session)) -> Response:
    if session is not None:
        rust.end_sessions(repo_of(request), session.user_id, session.token_hash)
    return _signed_out(request)


@router.get("/")
def home(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    language = requested_language(request)
    return RedirectResponse(f"/chats?lang={language}" if language else "/chats", status_code=303)


def _signed_out(request: Request) -> Response:
    if is_workspace(request):
        response = RedirectResponse("/chats", status_code=303)
        auth.set_workspace_cookie(response, WORKSPACE_COOKIE, "", max_age=0)
        return response
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


def _drop_expired(request: Request) -> None:
    """Истёкшие сессии всех пользователей — при входе, на странице сессий и перед «Выйти везде»: иначе
    брошенная сессия, которую браузер больше не пришлёт (get_viewer), жила бы в базе вечно."""
    rust.drop_expired(request.app.state, SESSION_LIMITS)


# --- своя учётная запись: сессии и пароль ------------------------------------------------

@router.get("/account/sessions")
def sessions(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Свои действующие сессии: начало, последнее действие и когда истечёт. Адресов и браузеров сессия не хранит."""
    _drop_expired(request)
    active = repo_of(request).sessions(viewer.user.id)
    rows = rust.session_rows(active, viewer.session.token_hash, datetime.fromisoformat, MAX_AGE, IDLE)
    return page(request, "account_sessions.html", viewer, rows=rows, idle_hours=IDLE // timedelta(hours=1),
                max_age_hours=MAX_AGE // timedelta(hours=1), active_keys=_active_keys(request, viewer))


def _active_keys(request: Request, viewer: Viewer) -> list[ApiKey]:
    """Действующие ключи доступа: «Выйти везде» и смена пароля их не отзывают (спецификация 2026-10-28, 6.1)."""
    return [key for key in repo_of(request).api_keys(viewer.user.id) if not key.disabled]


@router.post("/account/sessions/logout-all")
def logout_all(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Выйти на всех устройствах — и на этом тоже. В событии — число действовавших сессий."""
    _drop_expired(request)
    rust.end_sessions(repo_of(request), viewer.user.id, None)
    return _signed_out(request)


def _password_page(request: Request, viewer: Viewer, status_code: int = 200, error: str = "") -> Response:
    return page(request, "account_password.html", viewer, status_code=status_code, error=error, min_password=auth.MIN_PASSWORD,
                active_keys=_active_keys(request, viewer))


@router.get("/account/password")
def password_form(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    rust.password_form(viewer.user, None, auth.MIN_PASSWORD, for_request(request))
    return _password_page(request, viewer)


# async, как вход: текущий пароль проверяется в пуле Argon2, место ждётся в цикле событий (auth.check_password).
# Неверный текущий пароль — неудача входа этого логина: перебор пароля из чужой открытой сессии упирается в ту же паузу.
@router.post("/account/password")
async def change_own_password(
    request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer),
) -> Response:
    # Страница читает базу (число ключей) — в пуле потоков, как и таблица неудач.
    error = rust.password_form(viewer.user, form, auth.MIN_PASSWORD, for_request(request))
    if error is not None:
        return await run_in_threadpool(_password_page, request, viewer, 400, error)
    login, throttle = viewer.user.login, request.app.state.throttle
    new = form["password"]
    wait = await run_in_threadpool(throttle.attempt, login)          # в счёт паузы до проверки, как у входа
    if wait:
        error = _retry_error(request, wait)
        return await run_in_threadpool(_password_page, request, viewer, 429, error)
    try:
        password_ok = await auth.check_password(viewer.user.password_hash, str(form.get("current", "")))
    except auth.Busy:
        await run_in_threadpool(throttle.cancel, login)
        return await run_in_threadpool(_password_page, request, viewer, 503, "Сервер занят проверкой паролей — попробуйте позже")
    hashed = await auth.new_password_hash(new) if password_ok else ""
    return await run_in_threadpool(_change_own_password, request, viewer, password_ok, hashed)


def _change_own_password(request: Request, viewer: Viewer, password_ok: bool, new: str) -> Response:
    if not rust.change_own_password(request.app.state, viewer, password_ok, new, SESSION_LIMITS):
        return _password_page(request, viewer, 400, "Текущий пароль неверен")
    return _signed_out(request)
