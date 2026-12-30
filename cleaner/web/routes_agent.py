"""Шлюз для агентов (спецификация 2026-10-28, разделы 8, 9, 12). Anthropic Messages: Claude Code и другие агенты задают
ANTHROPIC_BASE_URL=https://<cleaner>:5464/agent/anthropic. OpenAI Chat Completions и Responses: OpenCode, Codex, SDK
OpenAI — base_url https://<cleaner>:5464/agent/openai/v1. Открывается только ключом доступа с доступом к модели;
ошибки — в виде протокола (обработчики — app.py)."""
import asyncio
import functools
import gzip
import io
import json
import logging
import re
import zlib
from collections.abc import AsyncIterator, Callable
from concurrent.futures import Executor, Future
from itertools import chain

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import Receive, Scope, Send

from cleaner.agent_service import CLIENT, SUBSCRIPTIONS, AgentCall, AgentRefused, AgentReply, AgentService
from cleaner.native import rust
from cleaner.storage.repo import API_KEY_PREFIX
from cleaner.web.deps import AGENT_BODY_BYTES, ApiCaller, get_api_caller, repo_of
from cleaner.web.drain import AgentExecutor

router = APIRouter(prefix="/agent/anthropic")
openai_router = APIRouter(prefix="/agent/openai")
MAX_BODY = AGENT_BODY_BYTES         # и после распаковки (8.2)
MAX_DEPTH = 64                      # обходы очистки рекурсивны: тело у предела разбора JSON уронило бы их (500)
_END = object()
_SURROGATE = re.compile(r"[\ud800-\udfff]")
log = logging.getLogger(__name__)


def _refused(status: int, message: str) -> AgentRefused:
    kind = "request_too_large" if status == 413 else "invalid_request_error"
    return AgentRefused(status, kind, f"Cleaner: {message}", reason="body")


def _inflate(raw: bytes, encoding: str) -> bytes:
    """gzip и deflate (zlib или без обёртки) с пределом распакованного: сжатая «бомба» не распаковывается целиком."""
    limit_error = f"тело запроса после распаковки больше {MAX_BODY // (1024 * 1024)} МиБ"
    if encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                out = stream.read(MAX_BODY + 1)
        except (OSError, EOFError, zlib.error):
            raise _refused(400, "тело запроса не распаковывается") from None
        if len(out) > MAX_BODY:
            raise _refused(413, limit_error)
        return out
    for wbits in (15, -15):
        decoder = zlib.decompressobj(wbits)
        try:
            out = decoder.decompress(raw, MAX_BODY + 1)
        except zlib.error:
            continue
        if len(out) > MAX_BODY or decoder.unconsumed_tail:
            raise _refused(413, limit_error)
        if decoder.eof and not decoder.unused_data:
            return out
    raise _refused(400, "тело запроса не распаковывается")


def _validate_json(value: object) -> None:
    """Проверить глубину и кодируемость строк. В стеке по одному итератору на уровень, даже для широкого массива."""
    if rust is not None:
        try:
            if not rust.valid_request_strings(value, MAX_DEPTH):
                raise _refused(400, f"тело запроса вложено глубже {MAX_DEPTH} уровней")
        except UnicodeError:
            raise _refused(400, "тело запроса — не JSON в UTF-8") from None
        return
    stack = [iter((value,))]
    while stack:
        node = next(stack[-1], _END)
        if node is _END:
            stack.pop()
        elif isinstance(node, (dict, list)):
            if len(stack) > MAX_DEPTH:
                raise _refused(400, f"тело запроса вложено глубже {MAX_DEPTH} уровней")
            stack.append(chain(node, node.values()) if isinstance(node, dict) else iter(node))
        elif isinstance(node, str) and not node.isascii() and _SURROGATE.search(node):
            raise _refused(400, "тело запроса — не JSON в UTF-8")


def _decode_body(raw: bytes, encoding: str) -> dict:
    if encoding in ("gzip", "deflate"):
        raw = _inflate(raw, encoding)
    elif encoding not in ("", "identity"):
        raise _refused(415, "такое сжатие тела не поддерживается — выключите его в агенте или выберите gzip")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        raise _refused(400, "тело запроса — не JSON в UTF-8") from None
    _validate_json(body)
    if not isinstance(body, dict):
        raise _refused(400, "тело запроса — не объект JSON")
    return body


async def _body(request: Request) -> dict:
    try:
        raw = b"".join([chunk async for chunk in request.stream()])  # сжатое тело ограничивает app.BodyLimit
    except StarletteHTTPException as exc:
        if exc.status_code != 413:
            raise
        raise _refused(413, f"тело запроса больше {MAX_BODY // (1024 * 1024)} МиБ") from None     # отказ по телу (12)
    encoding = request.headers.get("content-encoding", "").strip().lower()
    return await asyncio.get_running_loop().run_in_executor(request.app.state.agent_pool, _decode_body, raw, encoding)


def _agent(request: Request) -> AgentService:
    return request.app.state.agent


def _on_done(pool: Executor, future: Future, callback) -> None:
    if isinstance(pool, AgentExecutor):
        pool.on_done(future, callback)
    else:
        future.add_done_callback(callback)


class _Stream(StreamingResponse):
    """Поток ответа агенту. Агент ушёл раньше первого чтения (Starlette отменил отправку, пока шлюз очищал запрос или ждал
    заголовков провайдера): _in_pool не начинался, и поток закрывается здесь — в пуле, ждать в finally нельзя."""

    def __init__(self, pool: Executor, reply: AgentReply):
        self._pool, self._events, self._stop = pool, reply.events, reply.stop
        self._close: Callable[[], None] = reply.close or reply.events.close
        self._taken = False                     # закрытие взял на себя _in_pool
        super().__init__(self._in_pool(), status_code=reply.status, headers=reply.headers)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            if not self._taken:
                self._schedule_close()

    def _close_safely(self) -> None:
        try:
            self._close()
        except Exception as exc:
            log.error("Agent stream close failed: kind=%s", type(exc).__name__)

    def _close_if_cancelled(self, closing: Future) -> None:
        if closing.cancelled():
            self._close_safely()

    def _schedule_close(self) -> None:
        try:
            closing = self._pool.submit(self._close_safely)
        except RuntimeError:                     # пул уже остановлен, чтения в этот момент нет
            self._close_safely()
        else:
            _on_done(self._pool, closing, self._close_if_cancelled)

    def _close_after_read(self, reading: Future) -> None:
        if reading.cancelled():
            # shutdown(cancel_futures=True) отменяет задания под замком пула.
            self._close_safely()
        else:
            self._schedule_close()

    async def _in_pool(self) -> AsyncIterator[bytes]:
        """Поток ответа читается в пуле шлюза, а не в общем; агент закрыл соединение — поток закрывается там же, и журнал
        out и событие agent_send записываются.

        Агент ушёл, пока next ждёт провайдера: stop() рвёт соединение с провайдером, и поток пула свободен сразу, а не
        через 300 с. Закрытие ставится в очередь того же пула, когда next закончится: одновременно выполнять next
        и закрывать генератор нельзя. Очередь учитывает закрытие при подготовке обновления.
        Ждать в finally нельзя: Starlette отменяет чтение областью anyio, и любой await там отменяется сразу."""
        self._taken = True
        pool, events = self._pool, self._events
        reading: Future | None = None
        exhausted = False
        try:
            while True:
                try:
                    reading = pool.submit(next, events, _END)
                except RuntimeError:             # остановка пула, код и заголовки уже ушли
                    return
                chunk = await asyncio.wrap_future(reading)
                if chunk is _END:
                    exhausted = True
                    return
                yield chunk
        finally:
            if reading is not None and not reading.done():
                try:
                    if self._stop is not None:
                        self._stop()
                finally:
                    _on_done(self._pool, reading, self._close_after_read)
            elif not exhausted:
                self._schedule_close()


async def _handle(request: Request, caller: ApiCaller, path: str, protocol: str = "anthropic") -> Response:
    """path — путь у провайдера: у Anthropic — /v1/… к адресу без /v1, у OpenAI — к base_url, который кончается на /v1."""
    try:
        body = await _body(request)
    except AgentRefused as exc:
        # Отказ по телу — тоже событие (раздел 12); запись — вне цикла событий: замок базы бывает занят очисткой.
        audit = functools.partial(repo_of(request).audit, "agent_refused", caller.user.id, key=caller.key.id, reason=exc.reason)
        await asyncio.get_running_loop().run_in_executor(None, audit)
        raise
    call = AgentCall(
        caller.key, caller.user, protocol, path, request.url.query, dict(request.headers.items()), body,
    )
    pool = request.app.state.agent_pool
    future = pool.submit(_agent(request).handle, call)

    def close_unused(done: Future) -> None:
        if not done.cancelled() and done.exception() is None:
            unused = done.result()
            if unused.events is not None:
                _Stream(pool, unused)._schedule_close()

    try:
        reply: AgentReply = await asyncio.wrap_future(future)
    except BaseException:
        _on_done(pool, future, close_unused)
        raise
    if reply.events is not None:
        return _Stream(pool, reply)
    return Response(reply.body or b"", status_code=reply.status, headers=reply.headers)


@router.post("/v1/messages")
async def messages(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return await _handle(request, caller, "/v1/messages")


@router.post("/v1/messages/count_tokens")
async def count_tokens(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Та же очистка; провайдер без этого маршрута отвечает 404, и Claude Code считает сам (9.1)."""
    return await _handle(request, caller, "/v1/messages/count_tokens")


def _model_names(request: Request, caller: ApiCaller) -> list[str]:
    """Модели ключа, а если у ключа их нет в списке — все модели подключения. У подписки списка нет: Claude Code и Codex
    его у шлюза не спрашивают (проверки 18.1a 5Б и 5В), а модели подписки знает провайдер."""
    if caller.key.upstream in SUBSCRIPTIONS:
        raise AgentRefused(404, "not_found_error", "Cleaner: у ключа с подпиской списка моделей нет")
    if caller.key.upstream == CLIENT:       # Anthropic: ключ Studio — только Chat Completions
        raise AgentRefused(404, "not_found_error", "Cleaner: ключу Studio список моделей — /agent/openai/v1/models")
    kind, _, provider_id = (caller.key.upstream or "").partition(":")
    provider = repo_of(request).provider(provider_id) if kind == "provider" else None
    if provider is None:
        raise AgentRefused(403, "permission_error", "Cleaner: у ключа нет доступа к модели — он только для /api/v1")
    return list(provider.allowed_models(caller.key.models))


@router.get("/v1/models")
def models(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    names = _model_names(request, caller)
    if rust is not None:
        return JSONResponse(rust.model_list(names, True))
    data = [{"type": "model", "id": name, "display_name": name, "created_at": "1970-01-01T00:00:00Z"} for name in names]
    return JSONResponse({
        "data": data, "has_more": False, "first_id": names[0] if names else None, "last_id": names[-1] if names else None,
    })


def _check(request: Request, caller: ApiCaller, family: str) -> Response:
    """Самопроверка агента (раздел 14): ключ, доступ, протокол, модель (?model=…), слои, TLS и доступность провайдера —
    без текста пользователя. Вход подписки — Authorization, если это не сам ключ Cleaner."""
    authorization = request.headers.get("authorization", "").strip()
    login = authorization.partition(" ")[2].strip()
    result = _agent(request).check(
        caller.key, caller.user, family, model=request.query_params.get("model", "")[:200],
        tls=request.url.scheme == "https", login=bool(login) and not login.startswith(API_KEY_PREFIX),
        upstream=request.headers.get("x-cleaner-upstream", "").strip(), authorization=authorization,
    )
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


def _client_refused(status: int, code: str, message: str) -> AgentRefused:
    return AgentRefused(status, "not_found_error", f"Cleaner: {message}", reason=code)


def _text(content: object) -> str:
    """Содержимое сообщения строкой: части — склейкой их текста; прочее (null у вызова инструмента) — пусто."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part["text"] for part in content if isinstance(part, dict) and isinstance(part.get("text"), str))
    return ""


def _node_text(node: object) -> str:
    """Текст блока журнала: сообщение tool — его content, часть или текст content — поле text."""
    if isinstance(node, dict) and "role" in node:
        return _text(node.get("content"))
    return node["text"] if isinstance(node, dict) and isinstance(node.get("text"), str) else ""


@openai_router.get("/v1/cleaner/chats/{chat_id}/requests/{request_id}")
def client_sent(request: Request, chat_id: str, request_id: str, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """«Что ушло модели» (контракт Studio, спецификация Studio 6.2 п. 11): сообщения запроса со стороны провайдера —
    из квитанции (sent: роли и номера блоков, agent_service._outline) и журнала отправленного (вид блока у провайдера),
    число описаний инструментов, замены по типам — сумма журнала in этого запроса. Запрос, не ушедший провайдеру, —
    пустой список. Только ключу client и только в его контексте; квитанции или блока в журнале нет (журнал удалён за
    давностью) — 404 journal_gone."""
    repo = repo_of(request)
    chat = repo.chat(chat_id)
    if caller.key.upstream != CLIENT or chat is None or chat.user_id != caller.user.id or chat.kind != CLIENT:
        raise _client_refused(404, "chat", "контекст не найден")
    receipt = repo.agent_receipt(chat_id, request_id)
    if receipt is None:
        if request.app.state.agent.receipt_pending(chat_id, request_id, caller.key.id):
            return JSONResponse({"status": "pending"}, status_code=202,
                                headers={"retry-after": "1", "cache-control": "no-store"})
        receipt = repo.agent_receipt(chat_id, request_id)
        if receipt is None:
            raise _client_refused(404, "journal_gone", "журнал Cleaner удалён за давностью")
    if receipt.get("request_journal_error") and receipt.get("sent") is not None:
        raise _client_refused(503, "journal_unavailable", "квитанция сохранена, но запись блоков не завершилась")
    outline = receipt.get("sent")
    delivery = receipt.get("delivery", "responded" if isinstance(outline, dict) else "not_sent")
    if not isinstance(outline, dict):
        return JSONResponse({"messages": [], "tools": 0, "counts": {}, "delivery": delivery}, headers={"cache-control": "no-store"})
    blocks = receipt.get("blocks", [])

    def referenced(number: int) -> dict:
        if type(number) is not int or not 0 <= number < len(blocks):
            raise _client_refused(503, "journal_unavailable", "квитанция содержит неверную ссылку на блок")
        return blocks[number]

    if rust is not None:
        try:
            incoming, outgoing = rust.receipt_references(blocks, outline["messages"])
        except (ValueError, TypeError):
            raise _client_refused(503, "journal_unavailable", "квитанция содержит неверную ссылку на блок") from None
        wanted = {"in": incoming, "out": outgoing}
    else:
        wanted = {"in": [block["digest"] for block in blocks if block["direction"] == "in"], "out": []}
        for message in outline["messages"]:
            for number in (*message.get("blocks", ()), *message.get("calls", ()), message.get("reasoning")):
                if number is not None and (block := referenced(number))["direction"] == "out":
                    wanted["out"].append(block["digest"])
    entries = {direction: repo.ledger_get(chat_id, receipt["conversation"], direction, digests)
               for direction, digests in wanted.items()}

    def wire(number: int) -> object:
        block = referenced(number)
        entry = entries[block["direction"]].get(block["digest"])
        if entry is None:
            raise _client_refused(404, "journal_gone", "журнал Cleaner удалён за давностью")
        return json.loads(entry.wire)

    messages = _receipt_messages(outline["messages"], wire)
    if rust is not None:
        counts = rust.receipt_counts(wanted["in"], entries["in"])
    else:
        counts = {}
        for digest in wanted["in"]:
            for type_, count in entries["in"][digest].counts.items() if digest in entries["in"] else ():
                counts[type_] = counts.get(type_, 0) + count
    return JSONResponse({"messages": messages, "tools": outline.get("tools", 0), "counts": counts, "delivery": delivery},
                        headers={"cache-control": "no-store"})


def _receipt_messages(rows, wire):
    if rust is not None:
        return rust.receipt_messages(rows, wire)
    messages = []
    for message in rows:
        if "content" in message:                        # системное сообщение Cleaner о заменах
            messages.append({"role": message["role"], "content": message["content"]})
            continue
        nodes = [wire(number) for number in message["blocks"]]
        shown: dict[str, object] = {"role": message["role"], "content": "".join(map(_node_text, nodes))}
        if message.get("calls"):
            shown["tool_calls"] = [wire(number) for number in message["calls"]]
        if "reasoning" in message:
            shown["reasoning_content"] = wire(message["reasoning"])
        if message["role"] == "tool" and nodes and isinstance(nodes[0], dict):
            shown.update({key: nodes[0][key] for key in ("tool_call_id", "name") if isinstance(nodes[0].get(key), str)})
        messages.append(shown)
    return messages


@openai_router.get("/v1/models")
def openai_models(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    if caller.key.upstream == CLIENT:      # список провайдера из X-Cleaner-Upstream, как есть
        call = AgentCall(caller.key, caller.user, "chat", "/models", "", dict(request.headers.items()), {})
        reply = _agent(request).client_models(call)
        return Response(reply.body or b"", status_code=reply.status, headers=reply.headers)
    names = _model_names(request, caller)
    if rust is not None:
        return JSONResponse(rust.model_list(names, False))
    data = [{"id": name, "object": "model", "created": 0, "owned_by": "cleaner"} for name in names]
    return JSONResponse({"object": "list", "data": data})
