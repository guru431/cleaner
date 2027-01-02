"""Шлюз для агентов (спецификация 2026-10-28, разделы 8, 9, 12). Anthropic Messages: Claude Code и другие агенты задают
ANTHROPIC_BASE_URL=https://<cleaner>:5464/agent/anthropic. OpenAI Chat Completions и Responses: OpenCode, Codex, SDK
OpenAI — base_url https://<cleaner>:5464/agent/openai/v1. Открывается только ключом доступа с доступом к модели;
ошибки — в виде протокола (обработчики — app.py)."""
import asyncio
from collections.abc import AsyncIterator
from concurrent.futures import Executor

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import Receive, Scope, Send

from cleaner.agent_service import AgentRefused, AgentReply
from cleaner.native import rust
from cleaner.web.deps import AGENT_BODY_BYTES, ApiCaller, get_api_caller

router = APIRouter(prefix="/agent/anthropic")
openai_router = APIRouter(prefix="/agent/openai")
MAX_BODY = AGENT_BODY_BYTES         # и после распаковки (8.2)
MAX_DEPTH = 64                      # обходы очистки рекурсивны: тело у предела разбора JSON уронило бы их (500)


def _inflate(raw: bytes, encoding: str) -> bytes:
    return rust.agent_inflate(raw, encoding, MAX_BODY)


def _validate_json(value: object) -> None:
    rust.agent_validate_json(value, MAX_DEPTH)


def _decode_body(raw: bytes, encoding: str) -> dict:
    return rust.agent_decode_body(raw, encoding, MAX_BODY, MAX_DEPTH)


async def _body(request: Request) -> dict:
    try:
        raw = b"".join([chunk async for chunk in request.stream()])  # сжатое тело ограничивает app.BodyLimit
    except StarletteHTTPException as exc:
        if exc.status_code != 413:
            raise
        raise rust.agent_body_limit(MAX_BODY) from None
    encoding = request.headers.get("content-encoding", "")
    return await asyncio.get_running_loop().run_in_executor(request.app.state.agent_pool, _decode_body, raw, encoding)


class _Stream(StreamingResponse):
    """Чтение провайдера и закрытие потока выполняет пул шлюза.
    Разрыв соединения может случиться и до первого чтения. Оба finally
    обращаются к одной операции закрытия, которая учитывает начатый next().
    """

    def __init__(self, pool: Executor, reply: AgentReply):
        self._delivery = rust.AgentStreamDelivery(pool, reply)
        super().__init__(self._in_pool(), status_code=reply.status, headers=reply.headers)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._delivery.close()

    async def _in_pool(self) -> AsyncIterator[bytes]:
        try:
            while (reading := self._delivery.read()) is not None:
                chunk = await asyncio.wrap_future(reading)
                if not self._delivery.received(chunk):
                    return
                yield chunk
        finally:
            self._delivery.close()


async def _handle(request: Request, caller: ApiCaller, path: str, protocol: str = "anthropic") -> Response:
    """path — путь у провайдера: у Anthropic — /v1/… к адресу без /v1, у OpenAI — к base_url, который кончается на /v1."""
    try:
        body = await _body(request)
    except AgentRefused as exc:
        # Отказ по телу — тоже событие (раздел 12); запись — вне цикла событий: замок базы бывает занят очисткой.
        await asyncio.to_thread(rust.agent_body_refused, request, caller, exc.reason)
        raise
    pool, future = rust.agent_submit(request, caller, protocol, path, body)
    try:
        reply: AgentReply = await asyncio.wrap_future(future)
    except BaseException:
        rust.agent_abandoned(pool, future)
        raise
    return rust.agent_response(pool, reply, _Stream)


@router.post("/v1/messages")
async def messages(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return await _handle(request, caller, "/v1/messages")


@router.post("/v1/messages/count_tokens")
async def count_tokens(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Та же очистка; провайдер без этого маршрута отвечает 404, и Claude Code считает сам (9.1)."""
    return await _handle(request, caller, "/v1/messages/count_tokens")


@router.get("/v1/models")
def models(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return rust.agent_http_models(request, caller, True)


def _check(request: Request, caller: ApiCaller, family: str) -> Response:
    """Самопроверка агента (раздел 14): ключ, доступ, протокол, модель (?model=…), слои, TLS и доступность провайдера —
    без текста пользователя. Вход подписки — Authorization, если это не сам ключ Cleaner."""
    result = rust.agent_http_check(request.app.state.agent, request, caller, family)
    return JSONResponse(result, headers={"cache-control": "no-store"})


@router.get("/v1/cleaner/check")
def anthropic_check(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return _check(request, caller, "anthropic")


@openai_router.get("/v1/cleaner/check")
def openai_check(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return _check(request, caller, "openai")


@router.api_route("/api/hello", methods=["GET", "HEAD"], status_code=204, include_in_schema=False)
def hello() -> Response:
    """Проверка связи Claude Code при запуске (HEAD) — без ключа и без обращения к провайдеру."""
    return Response(status_code=204)


@openai_router.post("/v1/chat/completions")
async def chat_completions(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return await _handle(request, caller, "/chat/completions", "chat")


@openai_router.post("/v1/responses")
async def responses(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Codex — только HTTP с потоком событий: у своего провайдера WebSocket он не открывает (проверка 18.1a 5В)."""
    return await _handle(request, caller, "/responses", "responses")


@openai_router.get("/v1/cleaner/chats/{chat_id}/requests/{request_id}")
def client_sent(request: Request, chat_id: str, request_id: str, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """«Что ушло модели» (контракт Studio, спецификация Studio 6.2 п. 11): сообщения запроса со стороны провайдера —
    из квитанции (sent: роли и номера блоков) и журнала отправленного (вид блока у провайдера),
    число описаний инструментов, замены по типам — сумма журнала in этого запроса. Запрос, не ушедший провайдеру, —
    пустой список. Только ключу client и только в его контексте; квитанции или блока в журнале нет (журнал удалён за
    давностью) — 404 journal_gone."""
    return rust.agent_receipt_response(request, caller, chat_id, request_id)


@openai_router.get("/v1/models")
def openai_models(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return rust.agent_http_models(request, caller, False)
