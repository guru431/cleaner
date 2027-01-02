"""Сборка веб-приложения: маршруты, заголовки безопасности, страницы ошибок."""
import asyncio
import logging
import os
from contextlib import asynccontextmanager
from datetime import timezone, tzinfo
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from cleaner.agent_service import PRUNE_EVERY, AgentRefused
from cleaner.clock import Clock
from cleaner.egress import forward
from cleaner.egress.studio_oidc import StudioOIDC
from cleaner.native import rust
from cleaner.queueing import QueueFull
from cleaner.service import ManualTransferPending
from cleaner.storage.repo import Repository
from cleaner.web import (
    routes_agent, routes_api, routes_auth, routes_chats, routes_keys, routes_manual, routes_review, routes_send,
    routes_settings, routes_studio,
)
from cleaner.web.deps import AGENT_BODY_BYTES, MAX_BODY_BYTES, LoginRequired
from cleaner.web.drain import UpdateDrain
from cleaner.web.jobs import Jobs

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


class BodyLimit:
    """Предел тела запроса для всех маршрутов, вход тоже. Считаются принятые байты, а не заголовок
    Content-Length: у тела, присланного частями (chunked), этого заголовка нет.

    Резерв общего бюджета — объём из Content-Length (без него — предел маршрута), под адресом клиента
    (ADDRESS_BODY_BYTES) и только на время приёма тела: принятое тело дальше ограничивают очередь заданий и предел
    запросов агентов (AgentSlots), а не бюджет. Пауза в приёме тела дольше BODY_PAUSE — отказ 408."""

    def __init__(self, app: ASGIApp, limit: int = MAX_BODY_BYTES):
        self.app = app
        self.limit = limit

    def _limits(self) -> tuple[int, int, int, int]:
        return self.limit, AGENT_BODY_BYTES, LOGIN_BODY_BYTES, _UPLOAD_HEADROOM

    def _limit(self, scope: Scope) -> int:
        return rust.body_limit(scope, self._limits())

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        body = rust.admit_body(scope, self._limits(), ADDRESS_BODY_BYTES)
        if not isinstance(body, rust.IncomingBody):
            await body(scope, receive, send)
            return

        async def limited() -> Message:
            if body.complete:
                return await receive()          # после тела ответ ждёт разрыва соединения минутами: без срока
            try:
                async with asyncio.timeout(BODY_PAUSE):
                    message = await receive()
            except TimeoutError:
                raise StarletteHTTPException(408, "Тело запроса не пришло вовремя") from None
            body.receive(message)
            return message

        try:
            await self.app(scope, limited, send)
        finally:
            body.close()


_failure = rust.failure_response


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
        admitted, response = self.drain.gate.admit(scope, self.startup_gate, self.secure)
        try:
            handler = self.app if response is None else response
            await handler(scope, receive, send)
        finally:
            if admitted:
                self.drain.gate.leave()


def create_app(
    repo: Repository, clock: Clock, *, secure_cookies: bool, max_text_chars: int = 500_000,
    tz: tzinfo = timezone.utc, engines: Any = None, jobs: Jobs | None = None, max_file_mb: int = 50,
    sends: Jobs | None = None, cloud_send: Any = None, files: Jobs | None = None, measures: Jobs | None = None,
    cert_file: str = "", studio_oidc: StudioOIDC | None = None,
    client_networks: str | None = None, host_ip: str = "",
) -> FastAPI:
    async def prune_agent_until(stopping: asyncio.Event) -> None:
        while not stopping.is_set():
            try:
                await asyncio.to_thread(app.state.agent._prune)
            except Exception as exc:
                log.error("Agent retention cleanup failed: kind=%s", type(exc).__name__)
            try:
                await asyncio.wait_for(stopping.wait(), timeout=PRUNE_EVERY.total_seconds())
            except TimeoutError:
                continue

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            async with update.listen():
                stopping = asyncio.Event()
                retention = asyncio.create_task(prune_agent_until(stopping))
                try:
                    yield
                finally:
                    stopping.set()
                    await retention
        finally:
            # Завершить ответы и пометить прерванные задания до закрытия базы в CLI.
            rust.stop_server(app.state, pools, forward.close_clients)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    config = dict(
        host_ip=host_ip, client_networks=client_networks, secure_cookies=secure_cookies, tz=tz,
        cert_file=cert_file, studio_oidc=studio_oidc, engines=engines, cloud_send=cloud_send,
        max_text_chars=max_text_chars, max_file_mb=max_file_mb, drain_socket=os.environ.get("CLEANER_DRAIN_SOCKET", ""),
    )
    update, pools = rust.start_server(app.state, repo, clock, (jobs, sends, files, measures),
                                      (SEND_WORKERS, FILE_WORKERS, AGENT_WORKERS), config)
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
        return Response(
            rust.certificate_file(app.state.cert_file), media_type="application/x-pem-file",
            headers={"content-disposition": 'attachment; filename="cleaner-cert.pem"'},
        )

    @app.exception_handler(LoginRequired)
    async def to_login(request: Request, exc: LoginRequired) -> Response:
        return rust.login_required(request)

    @app.exception_handler(QueueFull)
    async def queue_full(request: Request, exc: QueueFull) -> Response:
        return rust.queue_response(request, exc)

    @app.exception_handler(ManualTransferPending)
    async def transfer_pending(request: Request, exc: ManualTransferPending) -> Response:
        return _failure(request, 409, str(exc))

    @app.exception_handler(AgentRefused)
    async def agent_refused(request: Request, exc: AgentRefused) -> Response:
        return rust.refusal_response(request, exc, True)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        return rust.refusal_response(request, exc, False)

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
            response = await asyncio.to_thread(rust.internal_response, request, type(exc).__name__, log)
        rust.secure_response(request, response, secure_cookies)
        return response

    app.add_middleware(UpdateAdmission, drain=update, secure=secure_cookies)
    return app
