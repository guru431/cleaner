"""Чаты: список с поиском, лента, ввод текста и ответа модели, состояние обработки, скачивание."""
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from cleaner.agent_service import CLIENT
from cleaner.core import leakcheck
from cleaner.core.agent import walk
from cleaner.native import rust
from cleaner.storage.repo import Chat
from cleaner.web import auth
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


def chat_list(request: Request, viewer: Viewer, query: str = "") -> list[ListedChat]:
    """Поиск по названиям и именам ключей — только среди чатов владельца. need=1 — только обычные чаты,
    которые требуют действия (NEEDS_ACTION)."""
    return rust.chat_sidebar(request, viewer.user.id, query, is_workspace(request), CLIENT, display_chat, ListedChat)


def queued_jobs(request: Request, viewer: Viewer) -> int:
    """Значок «Задания» в шапке: сколько заданий вошедшего в очереди и в работе — по памяти пулов, без базы. Те же
    задания, что на /jobs (у замера эталона чата нет — его там нет и здесь)."""
    return rust.queued_jobs(request.app.state.job_pools, viewer.user.id)


templates.env.globals["queued_jobs"] = queued_jobs          # шапка base.html — на каждой странице вошедшего


def studio_contexts(request: Request, viewer: Viewer) -> int:
    """Строка «Контексты Studio: N» в списке чатов: контекстов тысячи, и по одному список их не показывает."""
    return repo_of(request).chat_count(viewer.user.id, CLIENT)


templates.env.globals["studio_contexts"] = studio_contexts


input_view = rust.input_view
can_retry = rust.can_retry
layers_ran = rust.layers_ran


STAGES = ("Исходник", "Проверка", "Передача", "Восстановленный ответ")


def _chat_index(request: Request, viewer: Viewer, q: str = "") -> Response:
    response = page(request, "chats.html", viewer, chats=chat_list(request, viewer, q), q=q)
    if "kind" in request.query_params:
        if is_workspace(request):
            auth.set_workspace_cookie(response, "__Host-cleaner-workspace-chat-kind", request.state.chat_kind, max_age=365 * 86400)
        else:
            response.set_cookie("cleaner-chat-kind", request.state.chat_kind, max_age=365 * 86400,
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


# Причины удержания блока (7.4) — для журнала отправленного; значения не показываются.
REASON_NAMES = {
    "media": "изображение или файл", "blocked": "значение типа с «блокировать»", "failed": "очистка не выполнена",
    "address": "частный или локальный адрес совпал с подменой",
}


def _screen(request: Request, chat: Chat, viewer: Viewer, *, advanced: bool = False) -> Response:
    """Чат шлюза показывает журнал, контекст Studio — только счётчики и удаление."""
    template, context = rust.chat_screen(request, chat, for_request(request), CLIENT, advanced)
    return page(request, template, viewer, chat=chat, chats=chat_list(request, viewer), **context)


@router.get("/chats/{chat_id}")
def chat_page(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer, allow_client=True)
    return _screen(request, chat, viewer)


@router.get("/chats/{chat_id}/demo")
def demo(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    texts = rust.demo_texts(request.app.state, chat, LEDGER_PAGE, _UNREADABLE_NODE, walk.strings_of, leakcheck.check)
    return page(request, "demo.html", None, texts=texts, chat_id=chat_id)


@router.get("/chats/{chat_id}/advanced")
def advanced_chat(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = writable_chat(request, chat_id, viewer)
    return _screen(request, chat, viewer, advanced=True)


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
    target = rust.chat_text(service_of(request), chat_id, viewer.user.id, form,
                            request.headers.get("x-cleaner-back") == "advanced")
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/upload")
def upload(request: Request, chat_id: str, upload: list[Upload] = Depends(get_upload), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    target = rust.chat_upload(service_of(request), chat_id, viewer.user.id, upload,
                              request.headers.get("x-cleaner-back") == "advanced")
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
    target = rust.item_action(service_of(request), chat_id, viewer.user.id, item_id, "resume", form)
    return RedirectResponse(target, status_code=303)


@router.get("/jobs/status")
def my_jobs_status(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    snapshot = _jobs_snapshot(request, viewer)
    rust.jobs_update(request, viewer, snapshot, page)
    return JSONResponse(snapshot, headers={"Cache-Control": "no-store"})


@router.post("/jobs/{job_id}/cancel")
def cancel_job(request: Request, job_id: str, form: dict[str, str] = Depends(get_form),
               viewer: Viewer = Depends(get_viewer)) -> Response:
    rust.cancel_job(request.app.state.job_pools, viewer.user.id, job_id)
    return RedirectResponse("/jobs", status_code=303)


@router.post("/chats/{chat_id}/answer")
def add_answer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    target = rust.chat_answer(request.app.state, chat_id, viewer, form)
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/manual/cancel")
def cancel_transfer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                    viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    return RedirectResponse(rust.cancel_copy(repo_of(request), chat_id, form), status_code=303)


@router.get("/chats/{chat_id}/items/{item_id}/status")
def item_status(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Состояние обработки для опроса из app.js (раздел 14): коды и ход, без текста."""
    own_chat(request, chat_id, viewer)
    return JSONResponse(rust.item_progress(repo_of(request), chat_id, item_id, for_request(request), progress_text))


@router.post("/chats/{chat_id}/items/{item_id}/retry")
def retry(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    target = rust.item_action(service_of(request), chat_id, viewer.user.id, item_id, "retry", form)
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/edit")
def edit_text(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form),
              viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    choice = rust.revise_text(service_of(request), chat_id, viewer.user.id, item_id, form)
    if choice is not None:
        return page(request, "confirm_revision.html", viewer, choice=choice, form=form, cid=chat_id, item_id=item_id)
    return RedirectResponse(f"/chats/{chat_id}#item-{item_id}", status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/reviewed")
def mark_reviewed(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """«Отметить проверенным» на экране проверки: отметка показанного очищенного текста (поле digest). Возврат — с
    необязательным предложением сохранить текст как эталон (offer=gold — слово, не данные)."""
    writable_chat(request, chat_id, viewer)
    target = rust.item_action(service_of(request), chat_id, viewer.user.id, item_id, "reviewed", form)
    return RedirectResponse(target, status_code=303)


def gateway_ready(request):
    return rust.gateway_ready(request.app.state)


@router.post("/chats/{chat_id}/layers")
def set_layer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-3.8: слои 4 и 5 отключаются для чата явным действием; действует на следующие очистки."""
    writable_chat(request, chat_id, viewer)
    rust.chat_layer(request.app.state, chat_id, viewer.user.id, form)
    return RedirectResponse(f"/chats/{chat_id}/advanced", status_code=303)


@router.get("/chats/{chat_id}/items/{item_id}/download")
def download(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    text, filename = rust.download_input(service_of(request), chat_id, item_id)
    return Response(text, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})
