"""JSON-API для программ (FR-13; спецификация 2026-10-28, раздел 15): тонкий вход в ту же ChatService, что у
веб-интерфейса. Открывается только ключом доступа; чаты API — обычные чаты владельца ключа, видимые в интерфейсе."""
import asyncio
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from cleaner.native import rust
from cleaner.core.types import ChatState, EntityType
from cleaner.service import EditRefused, InputView, SendRefused, TextTooLong
from cleaner.integration import IntegrationService, provider_for
from cleaner.core.restore import StreamRestorer, restore as restore_text
from cleaner.storage.crypto import CryptoError
from cleaner.web import render
from cleaner.web.deps import (
    MAX_BODY_BYTES, ApiCaller, Upload, api_chat, api_writable_chat, bearer_token, get_api_caller, get_api_upload,
    repo_of, service_of,
)
from cleaner.web.routes_chats import input_view
from cleaner.web.jobs import MAX_WAIT


def _client_scope(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> None:
    """Ключ client (Studio) на /api/v1 только создаёт и удаляет контексты: прочие маршруты — 403 до разбора тела и до
    проверки чата. Маршрут узнаётся по обработчику, а не по строке пути."""
    rust.api_scope(caller.key, request.scope.get("endpoint"), create_chat, (add_text, add_file, item, restore))


router = APIRouter(prefix="/api/v1", dependencies=[Depends(_client_scope)])
deletion_router = APIRouter(prefix="/api/v1")
_TITLE = 200
_WORKING = ("queued", "running")
_POLL = 0.2                 # как часто маршрут texts смотрит, готов ли текст, пока ждёт wait секунд
_RECEIPT_LIMIT = MAX_BODY_BYTES - len(b'{"receipt": ""}')  # ASCII base64 + стандартная JSON-обёртка


class Body(BaseModel):
    """Тело запроса программы. Строка с «\\ud800» без пары — допустимый JSON, но не текст: её не закодировать в UTF-8
    для шифрования и базы. Отказ — 422, как у неверного тела, а не внутренняя ошибка."""

    @field_validator("*")
    @classmethod
    def _utf_8(cls, value: object) -> object:
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("строка не в UTF-8") from None
        return value


class ChatIn(Body):
    title: str = ""
    label_style: Literal["angle", "square"] | None = None          # без поля — настройка администратора (FR-5.10)
    layers: dict[Literal["ner", "llm"], bool] = {}


class TextIn(Body):
    text: str
    wait: int = Field(30, ge=0, le=60)
    strict_config: bool = False


class AnswerIn(Body):
    text: str


class RuleIn(Body):
    action: Literal["mask", "unmask"]
    value: str
    item_id: str = ""           # mask: текст, в котором есть фрагмент, — как выделение на экране проверки
    type: str = ""              # mask: код типа (EntityType)


class StudioBody(Body):
    model_config = ConfigDict(extra="forbid")


class RequestMessage(StudioBody):
    role: Literal["system", "user", "assistant"]
    content: str


class RequestRule(StudioBody):
    action: Literal["mask", "unmask"]
    value: str = Field(min_length=1, max_length=2000)
    type: EntityType | None = None


class RequestIn(StudioBody):
    model: str = Field(min_length=1, max_length=200)
    messages: list[RequestMessage] = Field(min_length=1, max_length=1000)
    rules: list[RequestRule] = Field(default_factory=list, max_length=100)


class SendRequestIn(StudioBody):
    receipt: str = Field(min_length=1, max_length=_RECEIPT_LIMIT)


class LocalRequestIn(StudioBody):
    messages: list[RequestMessage] = Field(min_length=1, max_length=1000)


def _request_caller(request: Request, chat_id: str, caller: ApiCaller = Depends(get_api_caller)) -> ApiCaller:
    # Ownership must be checked before body validation, including malformed bodies from another owner.
    api_writable_chat(request, chat_id, caller)
    return caller


@router.get("/models")
def integration_models(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    try:
        _, models = provider_for(repo_of(request), caller.key)
    except SendRefused as exc:
        raise HTTPException(403, str(exc)) from None
    return JSONResponse({"data": [{"id": model} for model in models]})


@router.post("/chats/{chat_id}/requests")
def prepare_request(request: Request, chat_id: str, body: RequestIn,
                    caller: ApiCaller = Depends(_request_caller)) -> Response:
    result = rust.api_preview(IntegrationService.from_service(service_of(request)), chat_id, caller, body,
                              _RECEIPT_LIMIT, False)
    return JSONResponse(result)


@router.post("/chats/{chat_id}/requests/send", status_code=202)
def send_request(request: Request, chat_id: str, body: SendRequestIn,
                 caller: ApiCaller = Depends(_request_caller)) -> Response:
    result = rust.api_send(IntegrationService.from_service(service_of(request)), chat_id, caller, body.receipt, False)
    return JSONResponse(result, status_code=202)


@router.get("/chats/{chat_id}/answers/{item_id}/events")
def answer_events(request: Request, chat_id: str, item_id: str,
                  caller: ApiCaller = Depends(get_api_caller)) -> Response:
    api_chat(request, chat_id, caller)
    repo, service = repo_of(request), service_of(request)
    item = repo.item(chat_id, item_id)
    stream = rust.AnswerEvents(item, True, time.monotonic(), MAX_WAIT)
    try:
        state, _ = repo.load_state(chat_id)
    except KeyError:
        raise HTTPException(404, "Ответ не найден") from None
    settings = repo.settings()
    restorer = StreamRestorer(state, settings)

    def final_result(text):
        with repo.lock:
            current, _ = repo.load_state(chat_id)
            rules = repo.settings()
        return restore_text(current, text, rules)

    async def events():
        live = None
        while True:
            if await request.is_disconnected():
                return
            if live is None:
                live = service.live.get(item_id)
            if stream.should_poll(time.monotonic()):
                status = await run_in_threadpool(repo.item_status, chat_id, item_id)
                frame = stream.queued(status, False, time.monotonic())
                if frame:
                    yield frame[1]
                    return
            if live is not None:
                text = live.text()
                if len(text) > stream.seen:
                    try:
                        yield await run_in_threadpool(stream.push, text, restorer)
                    except ValueError:
                        yield stream.failed("Не удалось восстановить ответ")
                        return
            if live is None or live.finished:
                final = await run_in_threadpool(repo.item, chat_id, item_id)
                try:
                    frame = await run_in_threadpool(stream.finish, final, final_result)
                except KeyError:
                    frame = stream.failed("Ответ удалён")
                except (ValueError, CryptoError):
                    frame = stream.failed("Не удалось восстановить ответ")
                if frame is not None:
                    yield frame
                    return
            yield ": keepalive\n\n"
            await asyncio.sleep(0.25)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.post("/chats/{chat_id}/answers/{item_id}/stop", status_code=204)
def stop_answer(request: Request, chat_id: str, item_id: str,
                caller: ApiCaller = Depends(get_api_caller)) -> Response:
    rust.api_stop(request.app.state, chat_id, item_id, caller)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/local-requests")
def prepare_local_request(request: Request, chat_id: str, body: LocalRequestIn,
                          caller: ApiCaller = Depends(_request_caller)) -> Response:
    result = rust.api_preview(IntegrationService.from_service(service_of(request)), chat_id, caller, body,
                              _RECEIPT_LIMIT, True)
    return JSONResponse(result)


@router.post("/chats/{chat_id}/local-requests/send", status_code=202)
def send_local_request(request: Request, chat_id: str, body: SendRequestIn,
                       caller: ApiCaller = Depends(_request_caller)) -> Response:
    result = rust.api_send(IntegrationService.from_service(service_of(request)), chat_id, caller, body.receipt, True)
    return JSONResponse(result, status_code=202)


def replacements(item, state: ChatState) -> list[dict]:
    return rust.api_replacements(item.spans, state.entities)


def _text_result(view: InputView, state: ChatState) -> dict:
    """Состояние и результат входного текста. Позиции замен — в исходном тексте; очищенный текст — только
    выдаваемый (SEC-2, FR-4.2), как у скачивания на странице."""
    return rust.api_text_result(view, state.entities)


def _item_result(request: Request, chat_id: str, item_id: str) -> dict:
    try:
        view = service_of(request).view(chat_id, item_id)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None          # удалён, пока текст ждал очереди
    return _text_result(input_view(view, item_id), view.state)


def _status(request: Request, chat_id: str, item_id: str) -> str | None:
    """Статус элемента; None — его нет (чат удалили, пока текст ждал)."""
    return repo_of(request).item_status(chat_id, item_id)


@router.post("/chats")
def create_chat(request: Request, body: ChatIn, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    chat_id = rust.new_api_chat(request.app.state, body, caller, _TITLE)
    return JSONResponse({"id": chat_id}, status_code=201)


@router.get("/chats")
def chats(request: Request, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    return JSONResponse(rust.api_chat_list(repo_of(request).chats(caller.user.id)))


@deletion_router.delete("/chats/{chat_id}")
def delete_chat(request: Request, chat_id: str) -> Response:
    """FR-1.4 без подтверждения: вызов и есть подтверждение."""
    rust.api_delete(request, chat_id, bearer_token(request), get_api_caller)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/texts")
async def add_text(request: Request, chat_id: str, body: TextIn, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Очистка — то же задание в общем пуле, что у страницы. Маршрут ждёт его до wait секунд в цикле событий, не
    занимая поток пула; не дождался — 202 и опрос GET …/items/{item_id}."""
    try:
        item_id = await run_in_threadpool(rust.api_input, request.app.state, chat_id, caller, body, False)
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    deadline = time.monotonic() + body.wait
    while (status := await run_in_threadpool(_status, request, chat_id, item_id)) in _WORKING:
        if time.monotonic() >= deadline:
            return JSONResponse({"item_id": item_id, "status": status}, status_code=202)
        await asyncio.sleep(_POLL)
    if status is None:
        raise HTTPException(404, "Чат не найден")
    return JSONResponse(await run_in_threadpool(_item_result, request, chat_id, item_id))


@router.post("/chats/{chat_id}/files")
def add_file(
    request: Request, chat_id: str, upload: Upload = Depends(get_api_upload), caller: ApiCaller = Depends(get_api_caller),
) -> Response:
    """Файл — в очередь разбора (FR-2.2…2.9); результат — опросом GET …/items/{item_id}. У PDF — estimate: страниц,
    на распознавание и минут распознавания; PDF с текстом заведомо длиннее предела — сразу status failed."""
    result = rust.api_upload(request.app.state, chat_id, caller, upload)
    return JSONResponse(result, status_code=202)


@router.get("/chats/{chat_id}/items/{item_id}")
def item(request: Request, chat_id: str, item_id: str, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Входной текст чата; ответ модели и элемент другого чата — 404, как несуществующий."""
    api_chat(request, chat_id, caller)
    return JSONResponse(_item_result(request, chat_id, item_id))


@router.post("/chats/{chat_id}/restore")
def restore(request: Request, chat_id: str, body: AnswerIn, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Ответ модели — элементом чата, как вставленный на странице (FR-7); в ответе — восстановленный текст."""
    try:
        result = rust.api_input(request.app.state, chat_id, caller, body, True)
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    return JSONResponse(result)


@router.get("/chats/{chat_id}/entities")
def entities(request: Request, chat_id: str, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Таблица соответствий (FR-1.6): замены, значение при восстановлении, написания, число фрагментов во входных
    текстах — как таблица замен на странице, по типу и номеру."""
    api_chat(request, chat_id, caller)
    repo = repo_of(request)
    try:
        state, _ = repo.load_state(chat_id)
        items = repo.items(chat_id)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    names = render.surrogates_by_entity(state)
    return JSONResponse(rust.api_entities(state.entities, names, items))


@router.post("/chats/{chat_id}/rules")
def rules(request: Request, chat_id: str, body: RuleIn, caller: ApiCaller = Depends(get_api_caller)) -> Response:
    """Правка без предпросмотра: служба повторяет её при смене версии и возвращает сводку записанной правки.
    changed — сколько входных текстов изменилось. Замену назначают только фрагменту текста item_id."""
    api_writable_chat(request, chat_id, caller)
    return JSONResponse(edit_rule(request, chat_id, caller.user.id, body))


def edit_rule(request: Request, chat_id: str, user_id: str, body: RuleIn) -> dict:
    try:
        changed = rust.api_rule(service_of(request), chat_id, user_id, body, EntityType)
    except EditRefused as exc:
        raise HTTPException(422, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    return {"changed": changed}
