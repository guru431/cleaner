"""Облачная модель и локальная вместо облачной (FR-8, FR-9.4): выбор подключения, экран подтверждения,
поток ответа событиями сервера, остановка."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.core.restore import StreamRestorer
from cleaner.native import rust
from cleaner.service import Preview
from cleaner.web import render
from cleaner.web.answers import answer_stream
from cleaner.web.deps import Viewer, get_form, get_viewer, own_chat, page, repo_of, service_of, writable_chat
from cleaner.web.i18n import for_request, identity
from cleaner.web.routes_chats import _LISTED_PAGES
from cleaner.web.jobs import MAX_WAIT

router = APIRouter()
_TICK = 1.0           # как часто поток ответа показывает новые фрагменты, секунды: каждый показ — восстановление префикса


# В памяти хранится только зашифрованная квитанция, привязанная к чату и сессии.
ManualCopies = rust.ManualCopies


@router.post("/chats/{chat_id}/provider")
def choose(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-8.3: подключение и модель чата; пустой выбор — ручной режим."""
    writable_chat(request, chat_id, viewer)
    rust.choose_provider(service_of(request), chat_id, form)
    return RedirectResponse(f"/chats/{chat_id}/advanced", status_code=303)


def _request(preview: Preview, items, *, tr=identity, manual: bool = False) -> dict[str, object]:
    """Общее экранам отправки и переноса вручную: выбор состава, исключённое, итоговый объём и сам запрос."""
    return rust.request_page(preview, items, render.ROLE_NAMES, tr, _LISTED_PAGES, manual)


@router.get("/chats/{chat_id}/send")
def confirm(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-8.4: экран подтверждения показывает ровно то, что уйдёт, и что в запрос не вошло. Состав можно сократить
    (раздел 10.1): отправка — только кнопкой после пересборки, с отпечатком этого состава."""
    chat = writable_chat(request, chat_id, viewer)
    shown = rust.transfer_page(request.app.state, chat_id, render.ROLE_NAMES, for_request(request), _LISTED_PAGES, False)
    return page(request, "send.html", viewer, chat=chat, **shown)


@router.get("/chats/{chat_id}/manual")
def manual(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Перенос вручную (сценарий 5.1): весь очищенный диалог одним текстом с ролями и служебной инструкцией — тот же
    запрос и та же проверка утечек, что у отправки по API (SEC-2). При находке или блокировке копирования нет; нет его
    и когда сборка выдала бы новые замены (stale): страница предлагает очистить тексты чата заново."""
    chat = writable_chat(request, chat_id, viewer)
    shown = rust.transfer_page(request.app.state, chat_id, render.ROLE_NAMES, for_request(request), _LISTED_PAGES, True)
    return page(request, "manual.html", viewer, chat=chat, **shown)


@router.post("/chats/{chat_id}/manual/copied", status_code=204)
def manual_copied(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                  viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    rust.remember_copy(request.app.state, viewer.session.token_hash, chat_id, form)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/request")
def pick(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """«Пересобрать» в «Составе запроса» (раздел 10.1): выбор запоминается в чате, затем та же страница собирает запрос
    заново. shown — номера показанных элементов, in-N — отмеченные (номера не данные). Отправки и копирования здесь нет."""
    writable_chat(request, chat_id, viewer)
    return RedirectResponse(rust.select_items(repo_of(request), chat_id, form, None), status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/request")
def toggle(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Переключатель в ленте: элемент не входит в запросы (excluded=yes) или снова входит."""
    writable_chat(request, chat_id, viewer)
    return RedirectResponse(rust.select_items(repo_of(request), chat_id, form, item_id), status_code=303)


@router.post("/chats/{chat_id}/send")
def send(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    target = rust.send_message(request.app.state, chat_id, viewer.user.id, form, False)
    return RedirectResponse(target, status_code=303)


@router.get("/chats/{chat_id}/items/{item_id}/stream")
def stream(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """События сервера (раздел 14): весь восстановленный к этому моменту текст, затем «done» — страница
    перезагружается и показывает полное восстановление. Только чтение: генерация от соединения не зависит."""
    own_chat(request, chat_id, viewer)
    return answer_stream(request, chat_id, item_id, MAX_WAIT, _TICK, StreamRestorer)


@router.post("/chats/{chat_id}/items/{item_id}/stop")
def stop(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-8.6: генерацию можно остановить; полученная часть сохраняется неполной."""
    own_chat(request, chat_id, viewer)
    return RedirectResponse(rust.stop_message(service_of(request), chat_id, item_id), status_code=303)


@router.post("/chats/{chat_id}/ask-local")
def ask_local(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-9.4: вопрос локальной модели вместо облачной — без очистки: оригиналы уходят только по адресу локальной модели
    (петлевой, частный или доверенный, SEC-12), не облаку."""
    writable_chat(request, chat_id, viewer)
    target = rust.send_message(request.app.state, chat_id, viewer.user.id, form, True)
    return RedirectResponse(target, status_code=303)
