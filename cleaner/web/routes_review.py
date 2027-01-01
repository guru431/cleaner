"""Экран проверки, правки пользователя и таблица замен чата (FR-6, FR-1.6)."""
from collections.abc import Mapping

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.core.risk import KINDS
from cleaner.core.types import ChatState, EntityType, Policy
from cleaner.native import rust
from cleaner.service import UNDOABLE, EditRefused
from cleaner.storage.repo import Item
from cleaner.web import render
from cleaner.web.deps import Viewer, get_admin, get_form, get_viewer, own_chat, page, repo_of, service_of, writable_chat
from cleaner.web.i18n import error_text, for_request, identity, progress_text
from cleaner.web.routes_chats import LAYER_LABELS, LAYER_NAMES, OCR_ALL, can_retry, input_view
from cleaner.web.routes_chats import _unavailable, gateway_ready, layers_ran, shown_digest
from cleaner.service import last_included
from cleaner.web.routes_settings import POLICY_NAMES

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
    types = {}
    for kind, label in render.TYPE_NAMES.items():
        policy = policies.get(kind, Policy.MASK)
        types[kind] = tr(label), policy, tr(POLICY_NAMES[policy])
    sources = {key: (tr(SOURCE_SHORT.get(key, label)), tr(label)) for key, label in render.SOURCE_NAMES.items()}
    return rust.review_reasons(item, state.entities, types, sources, tr(_SENIORITY), tr)


def _edit(request: Request, chat_id: str, viewer: Viewer, form: dict[str, str], action: str, entity_id: str = "") -> Response:
    """Предпросмотр и применение используют одну правку. Секреты остаются в теле POST."""
    chat = own_chat(request, chat_id, viewer)
    try:
        details = rust.review_edit(request.app.state, chat_id, viewer.user.id, form,
                                   (action, entity_id, request.url.path), for_request(request), render.TYPE_NAMES)
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Сущность не найдена") from None
    back = _back(chat_id, form)
    if details is None:
        return RedirectResponse(back, status_code=303)
    return page(request, "edit_preview.html", viewer, chat=chat, back=back, **details)


@router.get("/chats/{chat_id}/items/{item_id}")
def review(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    tr = for_request(request)
    view = service_of(request).view(chat_id, item_id)
    entry = input_view(view, item_id)
    item, state = entry.item, view.state
    if item.status != "done":
        return page(request, "review.html", viewer, chat=chat, item=item, pending=True, retry=can_retry(item),
                    progress=progress_text(tr, item.meta), error=error_text(tr, item.meta.get("error", "")))
    names = render.surrogates_by_entity(state)
    why = _why(item, state, view.settings.policies, tr=tr)
    content = rust.review_content(entry, state, why, names, tr, render.TYPE_NAMES,
                                  (_NOTICES, render.SOURCE_NAMES, render.OPENED))
    repo = repo_of(request)
    items = repo.items(chat_id)
    last = last_included(items)
    unchecked = rust.unchecked_items(items, item_id, item.seq)
    hints, splits, secrets = rust.review_suggestions(item, state, names, (
        tr("Номер рядом с валютой или единицей измерения. Проверьте сумму."),
        tr("Разные правовые формы под одной меткой"), tr("Секрет"),
    ))
    risk = repo.item_risk(chat_id, item_id) if item.risk_status == "done" else None
    next_review = repo.next_ready_input(chat_id, item.seq)
    provider_id, model = repo.chat_provider(chat_id)
    unavailable = _unavailable(request, provider_id, model)
    service = service_of(request)
    with repo.lock:
        gold, contexts = service.gold_defaults(chat_id, item)
        revision = repo.gold_item_revision(chat_id, item.id, item.original)
    return page(
        request, "review.html", viewer, gold=gold, contexts=contexts,
        gold_digest=service.gold_digest(item, state, revision), chat=chat, item=item, deliverable=entry.deliverable,
        leaks=len(entry.leaks), blocked=len(entry.blocked),
        layers_ran=layers_ran(item), readiness=entry.readiness, shown=shown_digest(item), why=why, **content,
        # Предложение «Сохранить как эталон?» — сразу после «Отметить проверенным» (идея «Сбор собственного эталона…»).
        offer_gold=request.query_params.get("offer") == "gold" and entry.readiness == "reviewed",
        types=render.TYPE_NAMES, pending=False, retry=can_retry(item),
        **rust.review_extraction(item.meta, tr, OCR_ALL, LAYER_NAMES, LAYER_LABELS),
        risk=risk, risk_kinds=KINDS, clues=rust.review_clues(item, risk), hints=hints, unchecked=unchecked, gateway=gateway_ready(request),
        can_transfer=last is not None and last.kind == "input", stale=entry.stale,
        undo=repo_of(request).undo_action(chat_id), undo_names=UNDOABLE, next_review=next_review,
        transfer="send" if provider_id and not unavailable else "manual", transfer_note=unavailable,
        split_occurrences=splits, gold_secrets=secrets,
    )


@router.post("/chats/{chat_id}/items/{item_id}/risk")
def check_risk(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    try:
        service_of(request).check_risk(chat_id, viewer.user.id, item_id)
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    return RedirectResponse(f"/chats/{chat_id}/items/{item_id}", status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/gold")
def save_gold(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    from cleaner.eval.coverage import CHECKS

    try:
        service_of(request).save_gold(chat_id, viewer.user.id, item_id, **rust.gold_form(form, CHECKS))
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    return RedirectResponse(f"/chats/{chat_id}/items/{item_id}", status_code=303)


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
    # Таблице нужны состояние и замены текстов, а не вид чата: проверка утечек и восстановление ответов ей ни к чему.
    repo = repo_of(request)
    state, _ = repo.load_state(chat_id)
    items = repo.items(chat_id)
    # Фильтр по типу и страница — в адресе (коды и номер, не значения); неизвестный тип — отказ, номер — в пределах.
    code = request.query_params.get("type", "")
    token = request.query_params.get("search", "")
    shown_type, search = rust.entity_filter(repo, chat_id, code, token)
    table = _entity_page(state, items, shown_type, search, request.query_params.get("page", "1"))
    return page(
        request, "entities.html", viewer, chat=chat, types=render.TYPE_NAMES, shown_type=shown_type, **table,
        query=lambda target: rust.entities_query(code, target, token),
        back=rust.entities_query(code, table["number"], token).lstrip("?"),
        search=search, search_token=token,
        undo=repo.undo_action(chat_id), undo_names=UNDOABLE,
    )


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
    rust.dictionary_change(repo_of(request), viewer.user.id, form, "add", "", chat_id)
    try:
        service_of(request).refresh(chat_id, viewer.user.id)
    except EditRefused as exc:
        tr = for_request(request)
        message = tr("Запись добавлена в общий словарь. Чат не обновлён. {detail}", detail=error_text(tr, str(exc)))
        return page(request, "error.html", viewer, status_code=409, code=409, message=message,
                    back=(_back(chat_id, form), "К чату"), action=f"/chats/{chat_id}/refresh",
                    action_title="Повторить обновление чата",
                    action_fields={key: form[key] for key in ("item_id", "back") if key in form})
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    return RedirectResponse(_back(chat_id, form), status_code=303)
