"""Сборка веб-приложения: маршруты, заголовки безопасности, страницы ошибок."""
import asyncio
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import timezone, tzinfo
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from cleaner.agent_service import PRUNE_EVERY, AgentRefused, AgentService
from cleaner.clock import Clock
from cleaner.egress import cloud, forward
from cleaner.egress.studio_oidc import StudioOIDC
from cleaner.native import rust
from cleaner.queueing import QueueFull
from cleaner.service import ChatService, ManualTransferPending
from cleaner.storage.repo import Repository
from cleaner.web import (
    auth, i18n, routes_agent, routes_api, routes_auth, routes_chats, routes_keys, routes_manual, routes_review, routes_send,
    routes_settings, routes_studio,
)
from cleaner.web.deps import AGENT_BODY_BYTES, MAX_BODY_BYTES, LoginRequired, Viewer, cached_viewer, is_workspace, page
from cleaner.web.drain import AgentExecutor, UpdateDrain
from cleaner.web.network_access import NetworkAccess
from cleaner.web.jobs import FILE_INTERRUPTED, INTERRUPTED, Jobs, shutdown

log = logging.getLogger("cleaner.web")

SECURITY_HEADERS = rust.response_headers(False, None)
HSTS = rust.HSTS
SEND_WORKERS = 4
# Распознавание сканов ждёт шлюз, а не процессор; запросов распознавания одновременно столько же, сколько было
# при общем пуле, — служба OCR сервера держит ограниченную очередь.
FILE_WORKERS = 2
# Шлюз агентов — свой пул (спецификация 2026-10-28, раздел 13): запросы агентов не ждут за очисткой текстов интерфейса и
# отправками чата, и наоборот. Поток держится и всё время ответа провайдера.
AGENT_WORKERS = 8


_UPLOAD_HEADROOM = 1024 * 1024      # поля формы и заголовки частей multipart сверх самого файла
# Пауза в приёме тела запроса: дольше без единого куска — 408, и резерв бюджета отпущен. У uvicorn своего срока приёма
# тела нет. Срок на паузу, а не на всё тело: медленная, но идущая загрузка большого файла не обрывается. 60 с — как
# client_body_timeout у nginx: живой клиент столько не молчит посреди тела.
BODY_PAUSE = 60.0
# Резерв входного бюджета берётся до проверки входа и ключа, поэтому — под адресом клиента с личным пределом в четверть
# общего бюджета (512 МиБ): зависшие тела с одного узла не занимают весь бюджет, и вход, ввод текста и /api/v1
# остальных принимаются. Четверти хватает на четыре запроса агента по 32 МиБ.
ADDRESS_BODY_BYTES = 128 * 1024 * 1024
# Форма входа — логин, пароль и токен формы. 64 КиБ uvicorn и так держит в буфере каждого соединения (предел управления
# потоком), поэтому вход общий бюджет не резервирует и при занятом бюджете не получает 503.
LOGIN_BODY_BYTES = 64 * 1024
def _agent_busy(scope: Scope, limit: int) -> Response:
    message = f"шлюз агентов занят: одновременно идут {limit} запросов, повторите позже"
    _, _, body = rust.http_failure(scope["path"], 429, message, "busy")
    return JSONResponse(body, status_code=429, headers={"Retry-After": "5"})


class BodyLimit:
    """Предел тела запроса для всех маршрутов, вход тоже. Считаются принятые байты, а не заголовок
    Content-Length: у тела, присланного частями (chunked), этого заголовка нет.

    Резерв общего бюджета — объём из Content-Length (без него — предел маршрута), под адресом клиента
    (ADDRESS_BODY_BYTES) и только на время приёма тела: принятое тело дальше ограничивают очередь заданий и предел
    запросов агентов (AgentSlots), а не бюджет. Пауза в приёме тела дольше BODY_PAUSE — отказ 408."""

    def __init__(self, app: ASGIApp, limit: int = MAX_BODY_BYTES):
        self.app = app
        self.limit = limit

    def _admission(self, scope: Scope, method: str, headers) -> tuple[int, bool, bool]:
        files = getattr(scope["app"].state, "max_file_bytes", 0) + _UPLOAD_HEADROOM
        return rust.body_admission(method, scope["path"], headers,
                                   (self.limit, AGENT_BODY_BYTES, LOGIN_BODY_BYTES, files))

    def _limit(self, scope: Scope) -> int:
        return self._admission(scope, "", ())[0]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        received = 0
        limit, reserve, agent = self._admission(scope, scope.get("method", ""), scope.get("headers", ()))
        reservation = None
        complete = False

        async def limited() -> Message:
            nonlocal received, complete
            if complete:
                return await receive()          # после тела ответ ждёт разрыва соединения минутами: без срока
            try:
                async with asyncio.timeout(BODY_PAUSE):
                    message = await receive()
            except TimeoutError:
                raise StarletteHTTPException(408, "Тело запроса не пришло вовремя") from None
            received += len(message.get("body", b""))
            if received > limit:
                raise StarletteHTTPException(413, "Слишком большой запрос")
            if message["type"] == "http.disconnect" or not message.get("more_body", False):
                complete = True
                if reservation:
                    reservation.release()       # тело принято целиком: поток ответа резерв не держит
            return message

        slots = scope["app"].state.agent_slots if agent else None
        if slots is not None and not slots.acquire():
            await _agent_busy(scope, slots.limit)(scope, receive, send)
            return
        try:
            if reserve:
                client = scope.get("client")
                address = f"адрес {client[0] if client else ''}"
                try:
                    reservation = scope["app"].state.jobs.budget.reserve(
                        address, limit, count=0, user_bytes=ADDRESS_BODY_BYTES)
                except QueueFull as exc:
                    await _queue_error(Request(scope), exc)(scope, receive, send)
                    return
            try:
                await self.app(scope, limited, send)
            finally:
                if reservation:
                    reservation.release()
        finally:
            if slots is not None:
                slots.release()


def _failure(request: Request, status: int, detail: str = "", *, event: str = "", headers=None,
             reason: str = "", kind: str = "") -> Response:
    status, message, body = rust.http_failure(request.url.path, status, detail, event, reason, kind)
    if body is not None:
        return JSONResponse(body, status_code=status, headers=headers)
    if event == "update":
        # Вход закрыт до завершения обновления. Не читаем сессии из базы.
        return page(request, "error.html", None, status_code=status, code=status, message=message, back=None)
    response = _error_page(request, status, message)
    if headers:
        response.headers.update(headers)
    return response


def _signed_in(request: Request) -> Viewer | None:
    """Вошедший — для шапки страницы ошибки (меню, тема, выход). Нет сессии или её не прочитать (ошибка могла случиться
    в самой базе) — страница без шапки, как вход."""
    try:
        return cached_viewer(request)
    except Exception:
        return None


# Разделы настроек со своей страницей: ошибка формы раздела возвращает к нему.


def _back(request: Request, viewer: Viewer | None) -> tuple[str, str] | None:
    """Куда вернуться со страницы ошибки, кроме списка чатов. Адреса, откуда пришли, браузер не присылает
    (Referrer-Policy: no-referrer), поэтому — по пути запроса: свой чат, раздел настроек, ключи, своя страница.
    Та же страница, что открывалась (GET), — не ссылка: там та же ошибка."""
    if viewer is None:
        return None
    path = request.url.path
    navigation = rust.error_navigation(request.method, path, viewer.is_admin, routes_settings.PAGES)
    if navigation is None:
        return None
    target, label, chat_id = navigation
    if chat_id is not None:
        chat = request.app.state.repo.chat(chat_id)
        if chat is None or chat.user_id != viewer.user.id:
            return None
    return target, label


def _error_page(request: Request, status: int, message: str) -> Response:
    """Страница ошибки с шапкой вошедшего. Не собралась шапка (внутренняя ошибка могла быть в ней) — без шапки."""
    message = i18n.error_text(i18n.for_request(request), message)
    viewer = _signed_in(request)
    if viewer is not None:
        try:
            return page(request, "error.html", viewer, status_code=status, code=status, message=message,
                        back=_back(request, viewer))
        except Exception:
            pass
    return page(request, "error.html", None, status_code=status, code=status, message=message, back=None)


def _queue_error(request: Request, exc: QueueFull) -> Response:
    return _failure(request, exc.status, str(exc), event="queue", headers={"Retry-After": str(exc.retry_after)})


def _secure_response(request: Request, response: Response, secure: bool) -> None:
    issuer = request.app.state.studio_oidc.issuer if is_workspace(request) else None
    response.headers.update(rust.response_headers(secure, issuer))


class UpdateAdmission:
    """Считает весь HTTP-запрос до отдачи последней части ответа, включая SSE."""

    def __init__(self, app: ASGIApp, drain: UpdateDrain, secure: bool):
        self.app, self.drain, self.secure = app, drain, secure
        gate = os.environ.get("CLEANER_STARTUP_GATE")
        self.startup_gate = Path(gate) if gate else None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        access = scope["app"].state.network_access
        client = scope.get("client")
        if access is not None and not access.permits(client[0] if client else ""):
            headers = rust.response_headers(self.secure, None)
            await Response(status_code=403, headers=headers)(scope, receive, send)
            return
        gate = rust.update_gate(scope["method"], scope["path"],
                                self.startup_gate is not None and self.startup_gate.exists(), self.drain.client is not None)
        if gate == "static":
            await self.app(scope, receive, send)
            return
        if gate == "busy":
            request = Request(scope)
            response = _failure(request, 503, event="update")
            _secure_response(request, response, self.secure)
            response.headers["Retry-After"] = "5"
            await response(scope, receive, send)
            return
        self.drain.requests += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self.drain.requests -= 1


def _interrupt(repo: Repository) -> None:
    """Всё, что осталось в очереди или в работе, — отказ «прервано» с кнопкой повтора (NFR-6)."""
    interrupted = repo.fail_interrupted(INTERRUPTED, FILE_INTERRUPTED)
    if interrupted:
        repo.audit("jobs_interrupted", count=interrupted)


def create_app(
    repo: Repository, clock: Clock, *, secure_cookies: bool, max_text_chars: int = 500_000,
    tz: tzinfo = timezone.utc, engines: Any = None, jobs: Jobs | None = None, max_file_mb: int = 50,
    sends: Jobs | None = None, cloud_send: Any = None, files: Jobs | None = None, measures: Jobs | None = None,
    cert_file: str = "", studio_oidc: StudioOIDC | None = None,
    client_networks: str | None = None, host_ip: str = "",
) -> FastAPI:
    access = NetworkAccess.load(repo, host_ip, client_networks)
    jobs = jobs or Jobs()
    # Отправки облаку и разбор файлов — свои пулы: скан идёт минуту на страницу, и в общем пуле из двух потоков
    # два скана держали бы десятки минут и ответы облака, и каждый вставленный текст (раздел 14).
    sends = sends or Jobs(ThreadPoolExecutor(max_workers=SEND_WORKERS, thread_name_prefix="cleaner-send"))
    files = files or Jobs(ThreadPoolExecutor(max_workers=FILE_WORKERS, thread_name_prefix="cleaner-file"))
    # Замер эталонного набора идёт минуты и в общем пуле занял бы поток очистки текстов пользователей.
    measures = measures or Jobs(ThreadPoolExecutor(max_workers=1, thread_name_prefix="cleaner-eval"))
    for pool in (jobs, sends, files, measures):
        pool.budget = jobs.budget
        pool.now = clock.now
    service = ChatService(
        repo, max_text_chars, engines, submit=jobs.submit, send_submit=sends.submit, cloud_send=cloud_send or cloud.send,
        file_submit=files.submit, budget=jobs.budget, studio_issuer=studio_oidc.issuer if studio_oidc else None,
    )
    agent_pool = AgentExecutor(AGENT_WORKERS)
    update = UpdateDrain(jobs.budget, agent_pool, os.environ.get("CLEANER_DRAIN_SOCKET", ""))
    agent = AgentService(repo, engines, clock)

    async def prune_agent_until(stopping: asyncio.Event) -> None:
        while not stopping.is_set():
            try:
                await asyncio.to_thread(agent._prune)
            except Exception as exc:
                log.error("Agent retention cleanup failed: kind=%s", type(exc).__name__)
            try:
                await asyncio.wait_for(stopping.wait(), timeout=PRUNE_EVERY.total_seconds())
            except TimeoutError:
                continue

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with update.listen():
            stopping = asyncio.Event()
            retention = asyncio.create_task(prune_agent_until(stopping))
            try:
                yield
            finally:
                stopping.set()
                await retention
        agent_pool.shutdown(wait=False, cancel_futures=True)       # ответы агентам рвутся с остановкой; агент повторит
        forward.close_clients()                                     # соединения с провайдерами
        # Остановка: соединение с базой закрывается после этого (__main__). Недождавшиеся задания помечаются
        # здесь, пока оно открыто, — а не случайной ошибкой записи в закрытую базу и пометкой при следующем старте.
        # Их потоки процесс не ждёт: по SIGTERM uvicorn сразу после этого повторяет сигнал, и процесс кончается,
        # а если uvicorn.run вернулся (Ctrl+C), serve выходит по unfinished_jobs, сохраняя соединение до выхода (раздел 14).
        service.live.cancel_all()            # идущие ответы облака сохраняются неполными
        app.state.unfinished_jobs = shutdown(jobs, sends, files, measures) + agent_pool.pending()
        _interrupt(repo)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.repo = repo
    app.state.network_access = access
    app.state.issued_keys = routes_keys.IssuedKeys(clock, repo.global_key)
    app.state.manual_copies = routes_send.ManualCopies(clock)
    app.state.clock = clock
    app.state.engines = engines                      # cleaner.engines.Engines; в тестах — заглушка
    app.state.jobs = jobs
    app.state.job_pools = (jobs, files, sends, measures)
    app.state.measures = measures
    # Состояние замера — в памяти процесса: после перезапуска прерванного замера нет, а итог пишет само задание.
    app.state.measure = {"status": "idle"}
    app.state.unfinished_jobs = 0                    # сколько заданий остановка не дождалась (lifespan)
    app.state.max_file_bytes = max_file_mb * 1024 * 1024
    app.state.service = service
    app.state.agent = agent
    app.state.agent_pool = agent_pool
    app.state.agent_slots = rust.AgentSlots(AGENT_WORKERS)
    app.state.throttle = auth.Throttle(clock)
    app.state.workspace_throttle = auth.Throttle(clock)
    app.state.key_throttle = auth.Throttle(clock)            # неверные ключи доступа — по адресу клиента
    app.state.secure_cookies = secure_cookies
    app.state.studio_oidc = studio_oidc
    app.state.tz = tz
    app.state.cert_file = cert_file                  # сертификат TLS службы; пусто — без TLS
    _interrupt(repo)            # служба одна, очередь в памяти: всё «в работе» прервано (остановка без lifespan, сбой)
    routes_settings.apply_suffixes(repo)        # внутренние суффиксы, добавленные на странице встроенных списков
    app.mount("/static", StaticFiles(directory=Path(__file__).with_name("static")), name="static")
    # FastAPI собирает зависимости заново для каждого приложения, поэтому в маршрутах типы заданы напрямую.
    app.include_router(routes_auth.router)
    app.include_router(routes_studio.router)
    app.include_router(routes_chats.router)
    app.include_router(routes_review.router)
    app.include_router(routes_send.router)
    app.include_router(routes_settings.router)
    app.include_router(routes_keys.router)
    app.include_router(routes_api.router)
    app.include_router(routes_api.deletion_router)
    app.include_router(routes_manual.router)
    app.include_router(routes_agent.router)
    app.include_router(routes_agent.openai_router)

    @app.get("/cert.pem")
    def service_cert() -> Response:
        """Сертификат службы для агентов (план 5Г) — без входа: то же, что любой клиент получает при TLS-соединении
        (второе исключение AC-1.11). Только блоки сертификата: ключ TLS не отдаётся, даже если он с сертификатом в одном
        файле."""
        if not app.state.cert_file:
            raise StarletteHTTPException(404)
        try:
            blocks = rust.public_certificates(Path(app.state.cert_file).read_bytes())
        except FileNotFoundError:
            raise StarletteHTTPException(404) from None
        except OSError:
            raise StarletteHTTPException(503) from None
        if not blocks:
            raise StarletteHTTPException(404)
        return Response(
            blocks, media_type="application/x-pem-file",
            headers={"content-disposition": 'attachment; filename="cleaner-cert.pem"'},
        )

    @app.exception_handler(LoginRequired)
    async def to_login(request: Request, exc: LoginRequired) -> Response:
        if is_workspace(request):
            if request.headers.get("sec-fetch-dest") == "iframe":
                return page(request, "studio_workspace.html", None, status_code=401,
                            studio_origin=request.app.state.studio_oidc.issuer, expired=True)
            return Response(status_code=401)
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(QueueFull)
    async def queue_full(request: Request, exc: QueueFull) -> Response:
        return _queue_error(request, exc)

    @app.exception_handler(ManualTransferPending)
    async def transfer_pending(request: Request, exc: ManualTransferPending) -> Response:
        return _failure(request, 409, str(exc))

    @app.exception_handler(AgentRefused)
    async def agent_refused(request: Request, exc: AgentRefused) -> Response:
        return _failure(request, exc.status, exc.message, event="agent", headers=exc.headers,
                        reason=exc.reason, kind=exc.kind)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        return _failure(request, exc.status_code, str(exc.detail), event="http", headers=exc.headers,
                        reason=getattr(exc, "reason", ""))

    @app.exception_handler(RequestValidationError)
    async def bad_request(request: Request, exc: RequestValidationError) -> Response:
        # Стандартный ответ FastAPI повторяет присланные значения — здесь их нет.
        return _failure(request, 400, event="validation")

    # Раньше guard: так предел оказывается внутри него, и отказ 413 доходит до обработчика ошибок.
    app.add_middleware(BodyLimit)

    @app.middleware("http")
    async def guard(request: Request, call_next) -> Response:
        try:
            response = await call_next(request)
        except Exception as exc:
            # Только вид ошибки и путь: в тексте исключения может оказаться текст пользователя (SEC-11).
            log.error("ошибка %s при %s %s", type(exc).__name__, request.method, request.url.path)
            try:
                await asyncio.to_thread(repo.audit, "error", kind=type(exc).__name__, path=request.url.path)
            except Exception as audit_error:
                log.error("не удалось записать ошибку в журнал: %s", type(audit_error).__name__)
            response = _failure(request, 500, event="internal")
        _secure_response(request, response, secure_cookies)
        return response

    app.add_middleware(UpdateAdmission, drain=update, secure=secure_cookies)
    return app
