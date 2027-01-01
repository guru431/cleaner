"""Чаты: список с поиском, лента, ввод текста и ответа модели, состояние обработки, скачивание."""
from dataclasses import dataclass

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from cleaner.agent_service import CLIENT
from cleaner.core.entities import labels
from cleaner.core import leakcheck
from cleaner.core.agent import walk
from cleaner.engines import local_settings
from cleaner.local_llm import is_loopback
from cleaner.native import rust
from cleaner.service import ChatView, ConfirmRevision, EditRefused, InputView, TextTooLong
from cleaner.storage.repo import Chat, Item, StaleState
from cleaner.web import auth, render
from cleaner.web.deps import (
    Upload, Viewer, display_chat, get_form, get_upload, get_viewer, is_workspace, own_chat, page, repo_of, service_of, templates,
    writable_chat,
)
from cleaner.web.i18n import for_request, progress_text

router = APIRouter()
_TITLE = 200
LAYER_NAMES = {"ner": "Слой 4 — модели распознавания имён", "llm": "Слой 5 — локальная модель"}
# Подписи слоёв 4 и 5 для обычной работы — по тому, что они дают: номер слоя требует знать устройство Cleaner и стоит
# в пояснении (LAYER_NAMES) — в подсказке переключателя, в предупреждении проверки, в настройках умолчаний.
LAYER_LABELS = {"ner": "Имена и организации", "llm": "Допроверка локальной моделью"}
OCR_ALL = "Распознать текст на всех страницах PDF"      # подпись отметки в форме «Файл» и совет в предупреждениях
_LISTED_PAGES = 5           # больше — в заголовке ленты число, а не номера: список целиком — на экране проверки


@dataclass(frozen=True)
class ListedChat(Chat):
    agent_key: str = ""
    last_request: str = ""
    state: str = ""             # list_state: processing | answering | review | failed | "" — значок в списке
    group: str = ""             # «Сегодня» / «Вчера» / «Раньше» — по времени изменения в поясе интерфейса
    messages: int = 0
    duplicate: bool = False


def chat_filter(request: Request) -> str:
    cookie = "__Host-cleaner-workspace-chat-kind" if is_workspace(request) else "cleaner-chat-kind"
    selected = request.query_params.get("kind", request.cookies.get(cookie, "all"))
    return selected if selected in ("all", "chat", "agent") else "all"


def chat_list(request: Request, viewer: Viewer, query: str = "") -> list[ListedChat]:
    """Поиск по названиям и именам ключей — только среди чатов владельца. need=1 — только обычные чаты,
    которые требуют действия (NEEDS_ACTION)."""
    selected = request.state.chat_kind = chat_filter(request)
    return rust.chat_sidebar(request, viewer.user.id, query, selected, CLIENT, display_chat, ListedChat)


def queued_jobs(request: Request, viewer: Viewer) -> int:
    """Значок «Задания» в шапке: сколько заданий вошедшего в очереди и в работе — по памяти пулов, без базы. Те же
    задания, что на /jobs (у замера эталона чата нет — его там нет и здесь)."""
    return rust.queued_jobs(request.app.state.job_pools, viewer.user.id)


templates.env.globals["queued_jobs"] = queued_jobs          # шапка base.html — на каждой странице вошедшего


def studio_contexts(request: Request, viewer: Viewer) -> int:
    """Строка «Контексты Studio: N» в списке чатов: контекстов тысячи, и по одному список их не показывает."""
    return repo_of(request).chat_count(viewer.user.id, CLIENT)


templates.env.globals["studio_contexts"] = studio_contexts


def input_view(view: ChatView, item_id: str) -> InputView:
    entry = next((e for e in view.items if isinstance(e, InputView) and e.item.id == item_id), None)
    if entry is None:
        raise HTTPException(404, "Текст не найден")
    return entry


can_retry = rust.can_retry
layers_ran = rust.layers_ran


def shown_digest(item: Item) -> str:
    """Отпечаток очищенного текста, показанного пользователю: форма «Отметить проверенным» несёт его, и отметка
    ложится только на этот текст (repo.mark_reviewed). Текст и так на странице — отпечаток ничего не добавляет."""
    return rust.token_hash(item.sanitized or "")


STAGES = ("Исходник", "Проверка", "Передача", "Восстановленный ответ")


def _unavailable(request: Request, provider_id: str | None, model: str) -> str:
    return rust.provider_unavailable(repo_of(request), provider_id, model, for_request(request))


def _chat_index(request: Request, viewer: Viewer, q: str = "") -> Response:
    response = page(request, "chats.html", viewer, chats=chat_list(request, viewer, q), q=q)
    if "kind" in request.query_params:
        if is_workspace(request):
            auth.set_workspace_cookie(response, "__Host-cleaner-workspace-chat-kind", chat_filter(request), max_age=365 * 86400)
        else:
            response.set_cookie("cleaner-chat-kind", chat_filter(request), max_age=365 * 86400,
                                httponly=True, secure=request.app.state.secure_cookies, samesite="lax")
    return response


@router.get("/chats")
def chats(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    if "q" in request.query_params:
        clean = request.url.remove_query_params("q")
        return RedirectResponse(clean.path + ("?" + clean.query if clean.query else ""), status_code=303)
    return _chat_index(request, viewer)


@router.post("/chats/search")
def search_chats(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    response = _chat_index(request, viewer, form.get("q", "")[:_TITLE].strip())
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/chats")
def create_chat(request: Request, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    target = rust.chat_title(request.app.state, viewer.user.id, form, _TITLE, None)
    return RedirectResponse(target, status_code=303)


LEDGER_PAGE = 50
BLOCK_NAMES = {
    "text": "текст", "tool_result": "результат инструмента", "tool_use": "вызов инструмента", "image": "изображение",
    "document": "документ", "unreadable": "повреждённая запись",
}
_UNREADABLE_NODE = {"type": "unreadable", "text": "Запись журнала повреждена: содержимое недоступно"}


def _agent_chat(request: Request, chat: Chat, viewer: Viewer) -> Response:
    """Чат шлюза: журнал отправленного по LEDGER_PAGE записей, новые первыми; запись — блок у агента и у провайдера
    рядом, только для чтения (спецификация 2026-10-28, раздел 16).
    open=1 — проверка всего журнала чата (7.3): число замороженных блоков с открытым значением и только эти блоки.
    По запросу, а не при каждом открытии: проверка утечек стоит около 1,6 с на миллион знаков (замер 12.11.2026),
    а журнал хранит все разговоры за 30 дней."""
    repo = repo_of(request)
    tr = for_request(request)
    history = rust.ledger_page(
        repo, chat, request.query_params, LEDGER_PAGE, tr,
        (render.TYPE_NAMES, BLOCK_NAMES, REASON_NAMES, _UNREADABLE_NODE), (walk.strings_of, leakcheck.check),
    )
    return page(request, "agent_chat.html", viewer, chat=chat, chats=chat_list(request, viewer), **history)


# Причины удержания блока (7.4) — для журнала отправленного; значения не показываются.
REASON_NAMES = {
    "media": "изображение или файл", "blocked": "значение типа с «блокировать»", "failed": "очистка не выполнена",
    "address": "частный или локальный адрес совпал с подменой",
}


def _client_chat(request: Request, chat: Chat, viewer: Viewer) -> Response:
    """Контекст Studio (спецификация Studio 6.2 п. 11): даты, число запросов и замены по типам — только числа, и
    удаление. Журнал отправленного и квитанции (параметры open и request страницы чата шлюза) — 404."""
    totals = rust.client_totals(repo_of(request), chat.id, request.query_params, render.TYPE_NAMES, for_request(request))
    return page(request, "client_chat.html", viewer, chat=chat, chats=chat_list(request, viewer), **totals)


@router.get("/chats/{chat_id}")
def chat_page(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer, allow_client=True)
    try:
        if chat.kind == CLIENT:
            return _client_chat(request, chat, viewer)
        if chat.kind == "agent":
            return _agent_chat(request, chat, viewer)
        view = service_of(request).view(chat_id)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    context = rust.conversation_page(request, chat_id, view, for_request(request), _LISTED_PAGES, labels.DAMAGED, None)
    return page(request, "conversation.html", viewer, chat=chat, chats=chat_list(request, viewer), **context)


@router.get("/chats/{chat_id}/demo")
def demo(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    texts = rust.demo_texts(request.app.state, chat, LEDGER_PAGE, _UNREADABLE_NODE, walk.strings_of, leakcheck.check)
    return page(request, "demo.html", None, texts=texts, chat_id=chat_id)


@router.get("/chats/{chat_id}/advanced")
def advanced_chat(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = writable_chat(request, chat_id, viewer)
    try:
        view = service_of(request).view(chat_id)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    target = local_settings(repo_of(request))
    context = rust.conversation_page(request, chat_id, view, for_request(request), _LISTED_PAGES, labels.DAMAGED,
                                     (target, not is_loopback(target.url)))
    return page(
        request, "chat.html", viewer, chat=chat, chats=chat_list(request, viewer),
        gateway=gateway_ready(request), ocr_all=OCR_ALL, layer_names=LAYER_NAMES,
        layer_labels=LAYER_LABELS, stages=STAGES, **context,
    )


@router.get("/chats/{chat_id}/conversation")
def conversation(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    return RedirectResponse(f"/chats/{chat_id}", status_code=303)


@router.post("/chats/{chat_id}/rename")
def rename(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    target = rust.chat_title(request.app.state, viewer.user.id, form, _TITLE, chat_id)
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/delete")
def delete(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer, allow_client=True)
    target = rust.confirm_deletion(service_of(request), viewer.user.id, chat_id, form)
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/input")
def add_input(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    try:
        target = rust.chat_text(service_of(request), chat_id, viewer.user.id, form,
                                request.headers.get("x-cleaner-back") == "advanced")
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/upload")
def upload(request: Request, chat_id: str, upload: list[Upload] = Depends(get_upload), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    try:
        target = rust.chat_upload(service_of(request), chat_id, viewer.user.id, upload,
                                  request.headers.get("x-cleaner-back") == "advanced")
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    return RedirectResponse(target, status_code=303)


JOB_NAMES = {"file": "Извлечение файла", "text": "Очистка текста", "risk": "Проверка риска",
             "local": "Ответ локальной модели", "send": "Ответ облачной модели"}


def _jobs_snapshot(request: Request, viewer: Viewer) -> dict:
    return rust.jobs_snapshot(request, viewer.user.id, JOB_NAMES, for_request(request), display_chat, progress_text)


@router.get("/jobs")
def my_jobs(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    return page(request, "jobs.html", viewer, **_jobs_snapshot(request, viewer))


@router.post("/jobs/batch/{batch}/cancel")
def cancel_batch(request: Request, batch: str, form=Depends(get_form), viewer: Viewer = Depends(get_viewer)):
    rust.cancel_batch(request.app.state, viewer.user.id, batch)
    return RedirectResponse(f"/jobs#batch-{batch}", status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/resume")
def resume(request: Request, chat_id: str, item_id: str, form=Depends(get_form), viewer: Viewer = Depends(get_viewer)):
    writable_chat(request, chat_id, viewer)
    try:
        service_of(request).resume_previous(chat_id, viewer.user.id, item_id)
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    return RedirectResponse(f"/chats/{chat_id}/items/{item_id}", status_code=303)


@router.get("/jobs/status")
def my_jobs_status(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    snapshot = _jobs_snapshot(request, viewer)
    batches = snapshot.pop("batches")
    snapshot["queued_jobs"] = queued_jobs(request, viewer)
    snapshot["batches"] = rust.job_status(batches)
    since = request.query_params.get("since")
    if since and since != snapshot["version"]:
        snapshot["html"] = page(request, "_job_list.html", viewer, jobs=snapshot["jobs"], batches=batches).body.decode()
    return JSONResponse(snapshot, headers={"Cache-Control": "no-store"})


@router.post("/jobs/{job_id}/cancel")
def cancel_job(request: Request, job_id: str, form: dict[str, str] = Depends(get_form),
               viewer: Viewer = Depends(get_viewer)) -> Response:
    rust.cancel_job(request.app.state.job_pools, viewer.user.id, job_id)
    return RedirectResponse("/jobs", status_code=303)


@router.post("/chats/{chat_id}/answer")
def add_answer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    try:
        target = rust.chat_answer(request.app.state, chat_id, viewer, form)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/manual/cancel")
def cancel_transfer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                    viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    repo_of(request).consume_manual_transfer(chat_id, form.get("transfer", ""))
    mode = "/advanced" if form.get("back") == "advanced" else ""
    return RedirectResponse(f"/chats/{chat_id}{mode}", status_code=303)


@router.get("/chats/{chat_id}/items/{item_id}/status")
def item_status(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Состояние обработки для опроса из app.js (раздел 14): коды и ход, без текста."""
    own_chat(request, chat_id, viewer)
    item = repo_of(request).item(chat_id, item_id)
    if item is None:
        raise HTTPException(404, "Текст не найден")
    return JSONResponse({"status": item.status, "risk": item.risk_status,
                         "progress": progress_text(for_request(request), item.meta)})


@router.post("/chats/{chat_id}/items/{item_id}/retry")
def retry(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    try:
        service_of(request).retry(chat_id, viewer.user.id, item_id)
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    return RedirectResponse(f"/chats/{chat_id}/items/{item_id}", status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/edit")
def edit_text(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form),
              viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    try:
        rust.revise_text(service_of(request), chat_id, viewer.user.id, item_id, form)
    except ConfirmRevision as exc:
        return page(request, "confirm_revision.html", viewer, choice=exc, form=form, cid=chat_id, item_id=item_id)
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except (EditRefused, StaleState) as exc:
        detail = str(exc) if isinstance(exc, EditRefused) else "Запрос изменился: проверьте его ещё раз"
        raise HTTPException(409, detail) from None
    return RedirectResponse(f"/chats/{chat_id}#item-{item_id}", status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/reviewed")
def mark_reviewed(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """«Отметить проверенным» на экране проверки: отметка показанного очищенного текста (поле digest). Возврат — с
    необязательным предложением сохранить текст как эталон (offer=gold — слово, не данные)."""
    writable_chat(request, chat_id, viewer)
    try:
        service_of(request).mark_reviewed(chat_id, viewer.user.id, item_id, form.get("digest", ""))
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    mode = "&back=advanced" if form.get("back") == "advanced" else ""
    return RedirectResponse(f"/chats/{chat_id}/items/{item_id}?offer=gold{mode}", status_code=303)


def gateway_ready(request):
    engines = request.app.state.engines
    return engines is not None and bool(getattr(engines, "key", True))


@router.post("/chats/{chat_id}/layers")
def set_layer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-3.8: слои 4 и 5 отключаются для чата явным действием; действует на следующие очистки."""
    writable_chat(request, chat_id, viewer)
    try:
        if form.get("layer") == "llm" and form.get("enabled") == "yes" and not gateway_ready(request):
            raise EditRefused("Укажите CLEANER_GATEWAY_KEY в окружении службы")
        service_of(request).set_layer(chat_id, viewer.user.id, form.get("layer", ""), form.get("enabled") == "yes")
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    return RedirectResponse(f"/chats/{chat_id}/advanced", status_code=303)


@router.get("/chats/{chat_id}/items/{item_id}/download")
def download(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    entry = input_view(service_of(request).view(chat_id, item_id), item_id)
    if not entry.deliverable:
        raise HTTPException(409, "Выдача заблокирована: текст не обработан, в нём найден оригинал или фрагмент запрещённого типа")
    return Response(
        entry.item.sanitized,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="cleaned-{entry.item.seq}.txt"'},
    )
