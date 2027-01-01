"""Экран проверки, правки пользователя и таблица замен чата (FR-6, FR-1.6)."""
from collections.abc import Mapping

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.core.risk import KINDS
from cleaner.core.types import ChatState, EntityType, Policy
from cleaner.native import rust
from cleaner.service import UNDOABLE
from cleaner.storage.repo import Item
from cleaner.web import render
from cleaner.web.deps import Viewer, get_admin, get_form, get_viewer, own_chat, page, repo_of, service_of, writable_chat
from cleaner.web.i18n import for_request, identity

router = APIRouter()
_NOTICES = {
    "surrogate_in_input": "В тексте есть замены этого чата — они оставлены как есть.",
    "surrogate_private_ip": "В тексте есть замены частных или локальных (fe80::) адресов этого чата — они оставлены "
                            "как есть. Такая замена может совпадать с настоящим адресом другого узла — проверьте: такой адрес уйдёт "
                            "модели открытым, а её ответ о нём восстановится в другой адрес.",
    "foreign_label": "В тексте есть строки вида метки, которых нет в таблице чата: в ответе модели они не восстановятся.",
}
# Строк таблицы замен на странице. Без страниц таблица чата с тысячами сущностей — мегабайты HTML и DOM на каждое
# открытие, а прежние списки кандидатов на объединение в каждой строке росли квадратично (аудит 21.10.2026).
ENTITIES_PAGE = 100
# Короткие метки источников для таблицы фрагментов; расшифровка — render.SOURCE_NAMES в подсказке.
SOURCE_SHORT = {"manual": "вручную", "rules": "С1", "secrets": "С2", "infra": "С3", "dict": "С3", "ner": "С4", "llm": "С5"}
_SENIORITY = (
    "Фрагмент нашли несколько слоёв. Где находки пересекаются, тип берётся по старшинству (FR-3.3): решение "
    "пользователя, секрет, подтверждённый формат, остальные правила и словари, модели распознавания имён, локальная модель."
)


def _back(chat_id: str, form: dict[str, str]) -> str:
    """Возврат после правки: к экрану проверки текста, на страницу переноса вручную (back=manual — её «Очистить тексты
    чата заново»), иначе в таблицу замен — на ту же страницу с тем же фильтром. Адрес собирается здесь, не из формы:
    из поля back берутся только известные слово, код типа и число."""
    return rust.review_return(chat_id, form.get("item_id", ""), form.get("back", ""), EntityType.__members__)


def _why(item: Item, state: ChatState, policies: Mapping[EntityType, Policy], *, tr=identity) -> dict[str, dict]:
    """Карточка «Почему скрыто» по каждому вхождению (FR-6.1): тип, источник, подтверждение формата, политика.
    Только коды и слова интерфейса — значений и оригиналов в ней нет (сущность — по замене)."""
    return rust.review_explanations(item, state, policies, tr)


def _edit(request: Request, chat_id: str, viewer: Viewer, form: dict[str, str], action: str, entity_id: str = "") -> Response:
    """Предпросмотр и применение используют одну правку. Секреты остаются в теле POST."""
    chat = own_chat(request, chat_id, viewer)
    details = rust.review_edit(request.app.state, chat_id, viewer.user.id, form,
                               (action, entity_id, request.url.path), for_request(request), render.TYPE_NAMES)
    back = _back(chat_id, form)
    if details is None:
        return RedirectResponse(back, status_code=303)
    return page(request, "edit_preview.html", viewer, chat=chat, back=back, **details)


@router.get("/chats/{chat_id}/items/{item_id}")
def review(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    context = rust.review_page(request, chat_id, item_id, for_request(request))
    return page(request, "review.html", viewer, chat=chat, risk_kinds=KINDS, undo_names=UNDOABLE, **context)


@router.post("/chats/{chat_id}/items/{item_id}/risk")
def check_risk(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    target = rust.item_action(service_of(request), chat_id, viewer.user.id, item_id, "risk", form)
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/gold")
def save_gold(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    target = rust.item_action(service_of(request), chat_id, viewer.user.id, item_id, "gold", form)
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/entities/split/preview")
@router.post("/chats/{chat_id}/entities/split")
def split_person(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                 viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "split")


@router.post("/chats/{chat_id}/mask")
@router.post("/chats/{chat_id}/mask/preview")
def mask(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "mask")


@router.post("/chats/{chat_id}/unmask")
@router.post("/chats/{chat_id}/unmask/preview")
def unmask(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "unmask")


@router.post("/chats/{chat_id}/undo")
@router.post("/chats/{chat_id}/undo/preview")
def undo(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Отмена последней правки — тоже через предпросмотр: она так же пересчитывает все тексты чата."""
    return _edit(request, chat_id, viewer, form, "undo")


@router.post("/chats/{chat_id}/refresh")
def refresh(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "refresh")


@router.post("/chats/{chat_id}/entities/search")
def search_entities(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                    viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    return RedirectResponse(rust.entity_search(repo_of(request), chat_id, form), status_code=303)


def _entity_page(state, items, shown_type, search, raw):
    return rust.entity_page(state, items, render.TYPE_NAMES, shown_type or "", search, raw, ENTITIES_PAGE)


@router.get("/chats/{chat_id}/entities")
def entities(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    table = rust.entity_table(repo_of(request), chat_id, request.query_params, render.TYPE_NAMES, ENTITIES_PAGE)
    return page(request, "entities.html", viewer, chat=chat, types=render.TYPE_NAMES, undo_names=UNDOABLE, **table)


@router.post("/chats/{chat_id}/entities/merge")
@router.post("/chats/{chat_id}/entities/merge/preview")
def merge(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "merge")


@router.post("/chats/{chat_id}/entities/{entity_id}/retype")
@router.post("/chats/{chat_id}/entities/{entity_id}/retype/preview")
def retype(request: Request, chat_id: str, entity_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "retype", entity_id)


@router.post("/chats/{chat_id}/entities/{entity_id}/restore-value/preview")
@router.post("/chats/{chat_id}/entities/{entity_id}/restore-value")
def restore_value(request: Request, chat_id: str, entity_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "restore-value", entity_id)


@router.post("/chats/{chat_id}/entities/{entity_id}/unmask")
@router.post("/chats/{chat_id}/entities/{entity_id}/unmask/preview")
def unmask_entity(request: Request, chat_id: str, entity_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, "unmask_entity", entity_id)


@router.post("/chats/{chat_id}/dictionary")
def to_dictionary(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    own_chat(request, chat_id, viewer)
    failure = rust.review_dictionary(request.app.state, chat_id, viewer.user.id, form, for_request(request))
    if failure:
        return page(request, "error.html", viewer, status_code=409, **failure)
    return RedirectResponse(_back(chat_id, form), status_code=303)
