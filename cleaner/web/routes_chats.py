"""Чаты: список с поиском, лента, ввод текста и ответа модели, состояние обработки, скачивание."""
import bisect
import hashlib
import json
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from cleaner.agent_service import CLIENT
from cleaner.core.entities import labels
from cleaner.core import leakcheck
from cleaner.core.agent import walk
from cleaner.core.types import ChatState, EntityType, Settings
from cleaner.engines import local_settings
from cleaner.local_llm import is_loopback
from cleaner.native import rust
from cleaner.service import LOCAL_PENDING, AnswerView, ChatView, ConfirmRevision, EditRefused, InputView, TextTooLong, last_included, local_pending
from cleaner.storage.repo import Chat, Item, StaleState
from cleaner.web import auth, render
from cleaner.web.deps import (
    Upload, Viewer, display_chat, get_form, get_upload, get_viewer, is_workspace, own_chat, page, repo_of, service_of, templates,
    writable_chat,
)
from cleaner.web.i18n import error_text, for_request, identity, progress_text

router = APIRouter()
_TITLE = 200
LAYER_NAMES = {"ner": "Слой 4 — модели распознавания имён", "llm": "Слой 5 — локальная модель"}
# Подписи слоёв 4 и 5 для обычной работы — по тому, что они дают: номер слоя требует знать устройство Cleaner и стоит
# в пояснении (LAYER_NAMES) — в подсказке переключателя, в предупреждении проверки, в настройках умолчаний.
LAYER_LABELS = {"ner": "Имена и организации", "llm": "Допроверка локальной моделью"}
OCR_ALL = "Распознать текст на всех страницах PDF"      # подпись отметки в форме «Файл» и совет в предупреждениях
_LISTED_PAGES = 5           # больше — в заголовке ленты число, а не номера: список целиком — на экране проверки


def partial_extraction(meta: dict[str, object], *, tr=identity) -> str:
    """Что из файла не попало в текст или могло не попасть — для «извлечено частично» в ленте. Только номера
    страниц и счётчики из meta (FR-11.2)."""
    pages = sorted(set(meta.get("unread_pages", [])) | set(meta.get("doubtful_pages", [])) | set(meta.get("failed_pages", [])))
    parts = []
    if pages:
        if len(pages) > _LISTED_PAGES:
            parts.append(tr("страниц — {count}", count=len(pages)))
        else:
            listed = ", ".join(map(str, pages))
            parts.append(tr("страница {pages}" if len(pages) == 1 else "страницы {pages}", pages=listed))
    missing = meta.get("omissions", {})
    for key, label in (("rows", "скрытых строк"), ("columns", "скрытых столбцов"), ("runs", "скрытых фрагментов Word"),
                       ("shapes", "скрытых фигур PowerPoint")):
        if key in missing:
            parts.append(f"{tr(label)} — {missing[key]}")
    if "slides" in missing:
        parts.append(tr("скрытые слайды") + " " + ", ".join(map(str, missing["slides"])))
    if "bcc" in missing:
        parts.append(tr("скрытая копия письма"))
    if meta.get("hidden_sheets"):
        parts.append(tr("скрытых листов — {count}", count=meta["hidden_sheets"]))
    if meta.get("numeric_conflicts"):
        parts.append(tr("расхождения чисел в PDF"))
    if meta.get("uncached_formulas"):
        parts.append(tr("формул без сохранённого результата — {count}", count=meta["uncached_formulas"]))
    if meta.get("formatted_columns"):
        parts.append(tr("форматы чисел Excel"))
    if meta.get("ambiguous_encoding"):
        parts.append(tr("неоднозначная кодировка"))
    if meta.get("truncated_utf8"):
        parts.append(tr("Неполный символ UTF-8"))
    if meta.get("omitted_attachments"):
        parts.append(tr("вложений — {count}", count=meta["omitted_attachments"]))
    if meta.get("images"):
        parts.append(tr("рисунков без распознавания — {count}", count=meta["images"]))
    return "; ".join(parts)


def extraction_ocr_pages(meta: dict) -> list[int]:
    if rust is not None:
        return rust.ocr_pages(meta)
    return sorted(set(meta.get("ocr_pages", ())) - set(meta.get("unread_pages", ())) - set(meta.get("failed_pages", ())))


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


# Состояния, которые требуют действия пользователя: отбор «требует действия» в списке чатов.
NEEDS_ACTION = ("review", "failed")


def list_state(items: list[tuple[str, str, bool]]) -> str:
    """Значок чата в списке (идея аудита 09.11.2026) — по состоянию элементов, без расшифровки и без
    проверки утечек: в том же порядке, что маршрут чата (route). Неотмеченный текст — «требуется проверка», и
    заблокированный тоже: блокировку и «проверено» решают проверка утечек и нынешние политики, их знает только страница
    чата, поэтому в списке ни «проверено», ни «блокировка» не утверждаются."""
    if rust is not None:
        return rust.chat_list_state(items)
    if next((status for kind, status, _ in reversed(items) if kind == "answer"), "") == "failed":
        return "failed"
    inputs = [(status, reviewed) for kind, status, reviewed in items if kind == "input"]
    if any(status == "failed" for status, _ in inputs):
        return "failed"
    if any(status in ("queued", "running") for status, _ in inputs):
        return "processing"
    if any(kind == "answer" and status in ("queued", "running") for kind, status, _ in items):
        return "answering"
    if any(status == "done" and not reviewed for status, reviewed in inputs):
        return "review"
    return ""


def _day_group(request: Request, iso: str) -> str:
    tz = request.app.state.tz
    today = request.app.state.clock.now().astimezone(tz).date()
    days = (today - datetime.fromisoformat(iso).astimezone(tz).date()).days
    return "Сегодня" if days <= 0 else "Вчера" if days == 1 else "Раньше"


def chat_list(request: Request, viewer: Viewer, query: str = "") -> list[ListedChat]:
    """Поиск по названиям и именам ключей — только среди чатов владельца. need=1 — только обычные чаты,
    которые требуют действия (NEEDS_ACTION)."""
    repo = repo_of(request)
    selected = request.state.chat_kind = chat_filter(request)
    keys = {key.id: key.name for key in repo.api_keys(viewer.user.id)}
    states = repo.item_states(viewer.user.id)
    chats = []
    displayed = [display_chat(request, chat) for chat in repo.chats(viewer.user.id, skip_kind=CLIENT)]
    agent_activity = (repo.agent_conversation_activity(viewer.user.id)
                      if selected in ("agent", "all") and any(chat.kind == "agent" for chat in displayed) else {})
    if rust is not None:
        rows = rust.chat_index([(c.id, c.title, c.kind) for c in displayed], keys, states, agent_activity, selected,
                               request.query_params.get("need") == "1", query)
        return [ListedChat(**vars(displayed[i]), agent_key=names, last_request=last, state=state,
                           messages=count, duplicate=duplicate, group=_day_group(request, displayed[i].updated_at))
                for i, names, last, state, count, duplicate in rows]
    titles = Counter(chat.title for chat in displayed)
    for chat in displayed:
        if selected != "all" and chat.kind != selected:
            continue
        conversations = agent_activity.get(chat.id, ())
        names = ", ".join(dict.fromkeys(keys[key] for key, _ in conversations if key in keys))
        last = max((last_seen for _, last_seen in conversations), default="")
        state = list_state(states.get(chat.id, [])) if chat.kind != "agent" else ""
        chats.append(ListedChat(**vars(chat), agent_key=names, last_request=last, state=state,
                                messages=len(states.get(chat.id, ())), duplicate=titles[chat.title] > 1,
                                group=_day_group(request, chat.updated_at)))
    if request.query_params.get("need") == "1":
        chats = [chat for chat in chats if chat.state in NEEDS_ACTION]
    needle = query.strip().lower()
    return [chat for chat in chats if needle in f"{chat.title} {chat.agent_key}".lower()] if needle else chats


def queued_jobs(request: Request, viewer: Viewer) -> int:
    """Значок «Задания» в шапке: сколько заданий вошедшего в очереди и в работе — по памяти пулов, без базы. Те же
    задания, что на /jobs (у замера эталона чата нет — его там нет и здесь)."""
    return sum(1 for pool in request.app.state.job_pools for job in pool.owned(viewer.user.id) if job["chat_id"])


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


def can_retry(item: Item) -> bool:
    """Заново очищается сохранённый текст: вставленный или уже извлечённый из файла (сам файл не хранится)."""
    return item.kind == "input" and item.status in ("done", "failed") and bool(item.original)


def layers_ran(item: Item) -> str:
    """Слои, выполненные для текста. Без отметки — текст очищен до слоёв 4 и 5 (этап 1), их не было (m-12)."""
    ran = item.meta.get("layers") or []
    return ", ".join(["1–3"] + [number for layer, number in (("ner", "4"), ("llm", "5")) if layer in ran])


def shown_digest(item: Item) -> str:
    """Отпечаток очищенного текста, показанного пользователю: форма «Отметить проверенным» несёт его, и отметка
    ложится только на этот текст (repo.mark_reviewed). Текст и так на странице — отпечаток ничего не добавляет."""
    return hashlib.sha256((item.sanitized or "").encode("utf-8")).hexdigest()


STAGES = ("Исходник", "Проверка", "Передача", "Восстановленный ответ")


def no_question(view: ChatView) -> str:
    """Почему передавать нечего — подсказка недоступных кнопок передачи: последним в запросе должен быть вопрос
    (раздел 10.1). Ответ, не полученный или оборванный ошибкой, не ход диалога — вопрос уходит снова (FR-8.9).
    Пусто — передать можно."""
    last = last_included([entry.item for entry in view.items])
    if last is None:
        return "В чате ещё нет текста: сначала добавьте текст или вопрос"
    if last.kind == "answer":
        return "Последним в чате стоит ответ: сначала добавьте текст или вопрос"
    return ""


def route(view: ChatView, chat_id: str, chosen: bool, off: str = "") -> dict[str, object]:
    """Маршрут чата (аудит интерфейса 21.10.2026): этап по последним элементам, готовность текстов и основное действие
    следующего шага. Готовность — по всем входным текстам чата: запрос собирается из всей истории (раздел 10.1), и
    текст, изменённый правкой после прошлого ответа, уйдёт в новом виде. Подсказка, а не запрет: копирование и
    отправку решают проверка утечек и политики, как прежде. chosen — выбранная модель доступна для отправки;
    off — почему выбранная недоступна (подключение выключено): тогда ручной перенос с этой подсказкой."""
    if rust is not None:
        return rust.chat_route(view.items, chat_id, chosen, off, last_included([e.item for e in view.items]))
    entries = [e for e in view.items if not e.item.excluded and e.item.source != "local"]
    if not entries:
        return {"stage": 0, "state": "", "action": None, "hint": "Вставьте текст или загрузите файл ниже"}
    last = last_included([e.item for e in entries])
    inputs = [entry for entry in entries if isinstance(entry, InputView)]
    if last and last.kind == "answer":
        # Проверка пройдена, только если все тексты отмечены проверенными; иначе этап «пропущен», а не зелёная галочка.
        skipped = (1,) if any(entry.readiness not in ("reviewed", "failed") for entry in inputs) else ()
        if last.status in ("queued", "running"):
            return {"stage": 3, "state": "", "action": None, "hint": "Модель отвечает…", "skipped": skipped}
        return {"stage": 3, "state": "", "action": None, "hint": "Продолжить — следующий текст или вопрос ниже",
                "skipped": skipped}
    ready = [entry.readiness for entry in inputs]
    if "processing" in ready:
        return {"stage": 0, "state": "processing", "action": None, "hint": "Дождитесь очистки"}
    # Пустой или оборванный ответ не входит в историю. Предлагаем снова подтвердить вопрос (FR-8.9).
    if entries[-1].item.kind == "answer" and last is not None:
        return {"stage": 2, "state": "failed", "action": ("Повторить", f"/chats/{chat_id}/send") if chosen else None,
                "hint": "Ответ не получен"}
    for state in ("blocked", "review"):
        first = next((entry for entry in inputs if entry.readiness == state), None)
        if first is not None:
            return {"stage": 1, "state": state, "action": ("Проверить", f"/chats/{chat_id}/items/{first.item.id}"), "hint": ""}
    if "reviewed" not in ready:
        first = inputs[-1] if inputs else None
        return {"stage": 0, "state": "failed" if first else "", "hint": "",
                "action": ("Открыть", f"#item-{first.item.id}") if first else None}
    if last is None:
        return {"stage": 0, "state": "", "action": None, "hint": "Вставьте текст или загрузите файл ниже"}
    if chosen:
        return {"stage": 2, "state": "reviewed", "action": ("Подтвердить отправку…", f"/chats/{chat_id}/send"), "hint": ""}
    return {"stage": 2, "state": "reviewed", "action": ("Подготовить диалог…", f"/chats/{chat_id}/manual"),
            "hint": off or "ответ модели — затем во вкладку «Ответ вручную»"}


def _unavailable(request: Request, provider_id: str | None, model: str) -> str:
    """Почему выбранную в чате модель нельзя использовать (те же условия, что у отправки, ChatService._connection);
    пусто — можно или модель не выбрана. Список моделей тогда показывает ручной режим, маршрут — эту подсказку."""
    if not provider_id:
        return ""
    provider = repo_of(request).provider(provider_id)
    if provider is None or model not in provider.models:
        return "Выбранной модели больше нет в подключениях: выберите модель ниже или скопируйте очищенное вручную"
    if not provider.enabled:
        return for_request(request)(
            "Подключение «{provider}» выключено администратором: выберите другую модель ниже или скопируйте "
            "очищенное вручную, ответ — во вкладку «Ответ вручную»", provider=provider.name,
        )
    return ""


def _entries(view: ChatView, *, tr=identity, editing: bool = False) -> list[dict[str, object]]:
    names = render.surrogates_by_entity(view.state)
    entries: list[dict[str, object]] = []
    for entry in view.items:
        item = entry.item
        if isinstance(entry, InputView):
            common = {
                "kind": "input", "id": item.id, "seq": item.seq, "source": item.source, "status": item.status,
                "excluded": item.excluded, "stale": entry.stale,
                "clean_digest": shown_digest(item) if entry.deliverable else "",
                "readiness": entry.readiness, "original": item.original,
                "batch": item.meta.get("batch"), "position": item.meta.get("position"),
            }
            if editing and item.original and item.status in ("done", "failed"):
                common["edit_digest"] = hashlib.sha256(item.original.encode()).hexdigest()
            if item.status != "done":
                entries.append(common | {
                    "error": error_text(tr, item.meta.get("error", "")), "progress": progress_text(tr, item.meta),
                    "retry": can_retry(item),
                })
                continue
            blocked = render.blocked_at(entry.blocked)
            entries.append(common | {
                "deliverable": entry.deliverable, "leaks": len(entry.leaks), "blocked": len(entry.blocked),
                "partial": partial_extraction(item.meta, tr=tr), "layers": layers_ran(item),
                "ocr": len(item.meta.get("ocr_pages", [])),
                "exposed": [", ".join(names.get(entity_id, ["?"])) for entity_id in item.exposed],
                "html": render.highlight(
                    item.sanitized or "", render.sanitized_marks(item, view.state, entry.leaks, blocked, tr=tr),
                ),
                "pickable": True, "excluded": item.excluded,
            })
        else:
            answer = {
                "kind": "answer", "id": item.id, "seq": item.seq, "raw": item.original, "source": item.source,
                "status": item.status, "error": error_text(tr, item.meta.get("error", "")), "model": item.meta.get("model", ""),
                "provider": item.meta.get("provider", ""), "counters": entry.result.counters,
                "edited": item.meta.get("restored_edited", False), "received_counts": item.meta.get("received_counts"),
                "edited_labels": item.meta.get("edited_labels"),
                "raw_edited": "revised_counts" in item.meta,
                "suspect": list(dict.fromkeys(labels.DAMAGED.findall(item.original)))[:20],
                "html": render.highlight(entry.result.text, render.restored_marks(entry.result.segments, tr=tr)),
                "raw_html": render.highlight(item.original, render.restored_marks(entry.result.raw_segments, tr=tr)),
                # Переключатель «не входит в запросы» — у ответа, который может стать ходом запроса (ChatService._turns).
                "pickable": item.source != "local" and item.status in ("done", "partial") and bool(item.original)
                and not item.meta.get("aborted"), "excluded": item.excluded,
            }
            if editing and item.status in ("done", "partial"):
                answer["edit_digest"] = hashlib.sha256(entry.result.text.encode()).hexdigest()
                if item.source != "local" and item.original:
                    answer["raw_digest"] = hashlib.sha256(item.original.encode()).hexdigest()
            entries.append(answer)
    return entries


def _local_hint(request: Request, target) -> str:
    """Куда уходят оригиналы с вопросом локальной модели (FR-9.4). Адрес бывает и частным, и доверенным (FR-9.1, SEC-12),
    и тогда это уже другой сервер. Показываются только узел и порт: учётные данные в адресе — не для подсказки."""
    parts = urlsplit(target.url)
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        port = None
    node = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    tr = for_request(request)
    if is_loopback(target.url):
        return tr("Без очистки: оригиналы остаются на этом сервере (локальная модель по адресу {node})", node=node)
    return tr("Без очистки: оригиналы уходят локальной модели на узел {node}", node=node)


def _choices(request: Request) -> list[tuple[str, str]]:
    """Подключения и модели для выбора в чате (FR-8.3): значение «id|модель» и подпись."""
    return [
        (f"{provider.id}|{model}", f"{provider.name} — {model}")
        for provider in repo_of(request).providers() if provider.enabled for model in provider.models
    ]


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
    now = request.app.state.clock.now()
    title = form.get("title", "").strip()[:_TITLE] or f"Чат от {now.astimezone(request.app.state.tz):%d.%m.%Y %H:%M}"
    chat_id = repo_of(request).create_chat(viewer.user.id, title, created_at=now)
    repo_of(request).audit("chat_created", viewer.user.id, chat_id)
    return RedirectResponse(f"/chats/{chat_id}", status_code=303)


LEDGER_PAGE = 50
BLOCK_NAMES = {
    "text": "текст", "tool_result": "результат инструмента", "tool_use": "вызов инструмента", "image": "изображение",
    "document": "документ", "unreadable": "повреждённая запись",
}
_UNREADABLE_NODE = {"type": "unreadable", "text": "Запись журнала повреждена: содержимое недоступно"}


def _ledger_node(raw: str) -> object:
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        return _UNREADABLE_NODE


def _ledger_html(node: object, tr):
    if node is _UNREADABLE_NODE:
        node = _UNREADABLE_NODE | {"text": tr(_UNREADABLE_NODE["text"])}
    return render.highlight(json.dumps(node, ensure_ascii=False, indent=1), [])


def _block_name(node: object, *, tr=identity) -> str:
    if isinstance(node, dict) and "input_schema" in node:
        return tr("описание инструмента")
    kind = node.get("type") if isinstance(node, dict) else None
    return tr(BLOCK_NAMES.get(kind, "блок")) if kind in BLOCK_NAMES or not kind else str(kind)


def _type_name(value: str, *, tr=identity) -> str:
    try:
        return tr(render.TYPE_NAMES[EntityType(value)])
    except (ValueError, KeyError):
        return value


def _opened(nodes: list[object], state: ChatState, settings: Settings) -> list[bool]:
    """В каких блоках известное значение открыто (FR-6.8, спецификация 2026-10-28, 7.3): одна проверка утечек на все
    строки страницы — таблица чата собирается один раз, — находки разносятся по блокам по позиции."""
    texts, starts, position = [], [], 0
    for node in nodes:
        text = "\n\n".join(walk.strings_of(node))
        starts.append(position)
        texts.append(text)
        position += len(text) + 2
    found = [False] * len(nodes)
    for leak in leakcheck.check("\n\n".join(texts), state, settings) if texts else ():
        found[bisect.bisect_right(starts, leak.start) - 1] = True
    return found


def _agent_chat(request: Request, chat: Chat, viewer: Viewer) -> Response:
    """Чат шлюза: журнал отправленного по LEDGER_PAGE записей, новые первыми; запись — блок у агента и у провайдера
    рядом, только для чтения (спецификация 2026-10-28, раздел 16).
    open=1 — проверка всего журнала чата (7.3): число замороженных блоков с открытым значением и только эти блоки.
    По запросу, а не при каждом открытии: проверка утечек стоит около 1,6 с на миллион знаков (замер 12.11.2026),
    а журнал хранит все разговоры за 30 дней."""
    repo = repo_of(request)
    tr = for_request(request)
    raw = request.query_params.get("offset", "0")
    offset = int(raw) if raw.isascii() and raw.isdigit() and len(raw) < 9 else 0
    every = request.query_params.get("open") == "1" and not request.query_params.get("request")
    shown = repo.ledger_page(chat.id, 0, -1) if every else repo.ledger_page(chat.id, offset, LEDGER_PAGE + 1)
    more = not every and len(shown) > LEDGER_PAGE
    if more:
        shown = shown[:LEDGER_PAGE]
    raw = request.query_params.get("receipts", "0")
    start = int(raw) if raw.isascii() and raw.isdigit() and len(raw) < 9 else 0
    reason = request.query_params.get("reason", "")
    if reason in ("held", "broken", "refused"):
        receipts, offset_scan = [], 0
        while len(receipts) <= start + LEDGER_PAGE:
            batch = repo.agent_receipts(chat.id, offset_scan, LEDGER_PAGE)
            for record in batch:
                if ((reason == "held" and any(record["withheld"].values())) or
                        (reason == "broken" and record["status"] >= 300 and record.get("delivery") != "not_sent") or
                        (reason == "refused" and record["status"] >= 300 and record.get("delivery") == "not_sent")):
                    receipts.append(record)
            if len(batch) < LEDGER_PAGE:
                break
            offset_scan += LEDGER_PAGE
        receipts = receipts[start:]
    else:
        reason = ""
        receipts = repo.agent_receipts(chat.id, start, LEDGER_PAGE + 1)
    selected = repo.agent_receipt(chat.id, request.query_params.get("request", ""))
    compare = repo.agent_receipt(chat.id, request.query_params.get("compare", ""))
    if (request.query_params.get("request") and not selected) or (request.query_params.get("compare") and not compare):
        raise HTTPException(404, "Квитанция не найдена")
    changes = None
    if selected and compare:
        previous = {(b["direction"], b["digest"]) for b in compare["blocks"]}
        changes = [i + 1 for i, b in enumerate(selected["blocks"]) if (b["direction"], b["digest"]) not in previous]
    if selected:
        shown = []
        for direction in ("in", "out"):
            digests = [block["digest"] for block in selected["blocks"] if block["direction"] == direction]
            entries = repo.ledger_get(chat.id, selected["conversation"], direction, digests)
            shown += [(entries[digest], selected["time"]) for digest in digests if digest in entries]
    conversations = {c.id: c for c in repo.chat_conversations(chat.id)}
    key_ids = {c.key_id for c in conversations.values()}
    keys = [key for key in repo.api_keys(chat.user_id) if key.id in key_ids]
    state, _ = repo.load_state(chat.id)
    nodes = [(_ledger_node(entry.local), _ledger_node(entry.wire)) for entry, _ in shown]
    opened = _opened([wire if not entry.withheld else {} for (entry, _), (_, wire) in zip(shown, nodes)], state, repo.settings())
    if every:
        kept = [number for number, open_here in enumerate(opened) if open_here]
        shown, nodes, opened = [shown[n] for n in kept], [nodes[n] for n in kept], [True] * len(kept)
        offset = 0
    rows = []
    for (entry, first_seen), (local, wire), open_here in zip(shown, nodes, opened):
        conversation = conversations.get(entry.conversation)
        rows.append({
            "time": first_seen, "conversation": entry.conversation[:8], "session": conversation.session if conversation else "",
            "direction": tr("агент → модель" if entry.direction == "in" else "модель → агент"),
            "kind": _block_name(local, tr=tr), "size": len(entry.local), "open": open_here,
            "withheld": tr(REASON_NAMES[entry.withheld]) if entry.withheld in REASON_NAMES else entry.withheld,
            "counts": ", ".join(f"{_type_name(type_, tr=tr)}: {count}" for type_, count in sorted(entry.counts.items())),
            "local": _ledger_html(local, tr), "wire": _ledger_html(wire, tr),
        })
    return page(
        request, "agent_chat.html", viewer, chat=chat, chats=chat_list(request, viewer), rows=rows,
        opened=sum(opened), keys=", ".join(key.name for key in keys if key), conversations=len(conversations),
        reason=reason,
        receipts=receipts[:LEDGER_PAGE], selected_request=selected, receipt_offset=start,
        next_receipts=len(receipts) > LEDGER_PAGE, compare=compare, changes=changes,
        offset=offset, more=more and not selected, step=LEDGER_PAGE, every=every,
    )


# Причины удержания блока (7.4) — для журнала отправленного; значения не показываются.
REASON_NAMES = {
    "media": "изображение или файл", "blocked": "значение типа с «блокировать»", "failed": "очистка не выполнена",
    "address": "частный или локальный адрес совпал с подменой",
}


def _client_chat(request: Request, chat: Chat, viewer: Viewer) -> Response:
    """Контекст Studio (спецификация Studio 6.2 п. 11): даты, число запросов и замены по типам — только числа, и
    удаление. Журнал отправленного и квитанции (параметры open и request страницы чата шлюза) — 404."""
    if "open" in request.query_params or "request" in request.query_params:
        raise HTTPException(404, "Чат не найден")
    repo = repo_of(request)
    tr = for_request(request)
    state, _ = repo.load_state(chat.id)
    types = Counter(entity.type for entity in state.entities.values())
    return page(
        request, "client_chat.html", viewer, chat=chat, chats=chat_list(request, viewer),
        requests=sum(c.requests for c in repo.chat_conversations(chat.id)),
        types=[(_type_name(type_.value, tr=tr), count) for type_, count in sorted(types.items(), key=lambda pair: pair[0].value)],
    )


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
    return page(request, "conversation.html", viewer, chat=chat, chats=chat_list(request, viewer),
                no_question=no_question(view), max_chars=service_of(request).max_text_chars,
                can_pick=any(e.item.kind == "input" and e.item.status == "done" for e in view.items),
                entries=_entries(view, tr=for_request(request), editing=True), transfer=repo_of(request).manual_transfer(chat_id),
                gold_count=len(links := repo_of(request).gold_links(chat_id)),
                gold_purposes=[meta.get("purpose") or None for meta in links.values()],
                 gold_revision=repo_of(request).gold_links_digest(links),
                 gold_changed=request.query_params.get("gold_changed") == "1")


@router.get("/chats/{chat_id}/demo")
def demo(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    if chat.kind == "agent":
        repo = repo_of(request)
        state, _ = repo.load_state(chat_id)
        nodes = [_ledger_node(entry.wire) for entry, _ in repo.ledger_page(chat_id, 0, LEDGER_PAGE)
                 if entry.direction == "in" and not entry.withheld]
        texts = [node["text"] for node, opened in zip(nodes, _opened(nodes, state, repo.settings()))
                 if not opened and isinstance(node, dict) and node.get("type") == "text" and isinstance(node.get("text"), str)]
    else:
        view = service_of(request).view(chat_id)
        texts = [e.item.sanitized for e in view.items if isinstance(e, InputView) and e.deliverable]
    return page(request, "demo.html", None, texts=texts, chat_id=chat_id)


@router.get("/chats/{chat_id}/advanced")
def advanced_chat(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = writable_chat(request, chat_id, viewer)
    try:
        view = service_of(request).view(chat_id)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    provider_id, model = repo_of(request).chat_provider(chat_id)
    off = _unavailable(request, provider_id, model)
    transfer = repo_of(request).manual_transfer(chat_id)
    target = local_settings(repo_of(request))
    selection, numbers = service_of(request).local_selection(target, view)
    local_turn = next((e.item for e in reversed(view.items)
                       if not e.item.excluded and e.item.source != "instruction" and e.item.original
                       and not e.item.meta.get("aborted") and (e.item.kind == "input" or e.item.status in ("done", "partial"))), None)
    progress = route(view, chat_id, bool(provider_id) and not off, off)
    if transfer and progress["action"] and progress["action"][1].endswith(("/manual", "/send")):
        progress["action"] = None
    return page(
        request, "chat.html", viewer, chat=chat, chats=chat_list(request, viewer),
        max_chars=service_of(request).max_text_chars, gateway=gateway_ready(request),
        entries=_entries(view, tr=for_request(request)), transfer=transfer,
        max_file_mb=request.app.state.max_file_bytes // (1024 * 1024), ocr_all=OCR_ALL,
        layers=service_of(request).layers(chat_id), layer_names=LAYER_NAMES, layer_labels=LAYER_LABELS,
        choices=_choices(request), chosen=f"{provider_id}|{model}" if provider_id else "",
        route=progress, stages=STAGES,
        local=request.app.state.engines is not None,
        local_selection=selection, local_numbers=numbers, local_model=target.model,
        remote_gateway=not is_loopback(target.url),
        local_hint=_local_hint(request, target) if request.app.state.engines is not None else "",
        local_pending=(LOCAL_PENDING if local_pending(entry.item for entry in view.items) else
                       "Добавьте вопрос" if not local_turn or local_turn.kind != "input" else ""),
        gold_count=len(links := repo_of(request).gold_links(chat_id)),
        gold_purposes=[meta.get("purpose") or None for meta in links.values()], no_question=no_question(view),
        gold_revision=repo_of(request).gold_links_digest(links), gold_changed=request.query_params.get("gold_changed") == "1",
    )


@router.get("/chats/{chat_id}/conversation")
def conversation(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    return RedirectResponse(f"/chats/{chat_id}", status_code=303)


@router.post("/chats/{chat_id}/rename")
def rename(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    title = form.get("title", "").strip()[:_TITLE]
    if not title:
        raise HTTPException(400, "Название не может быть пустым")
    repo_of(request).rename_chat(chat_id, title)
    target = f"/chats/{chat_id}/advanced" if form.get("back") == "advanced" else f"/chats/{chat_id}"
    return RedirectResponse(target, status_code=303)


@router.post("/chats/{chat_id}/delete")
def delete(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer, allow_client=True)
    if form.get("confirm") != "yes":
        raise HTTPException(400, "Подтвердите удаление")          # FR-1.4
    # Отметка «и примеры эталона» включена по умолчанию; снятой её видно только по полю gold_shown: форма без отметки
    # (примеров не было при показе, прежние формы) удаляет и примеры, появившиеся с тех пор.
    keep = form.get("gold_shown") == "yes" and form.get("gold") != "yes"
    try:
        service_of(request).delete_chat(chat_id, viewer.user.id, gold=not keep, shown=form.get("gold_revision"))
    except StaleState:
        mode = "/advanced" if form.get("back") == "advanced" else ""
        return RedirectResponse(f"/chats/{chat_id}{mode}?gold_changed=1#delete-chat", status_code=303)
    return RedirectResponse("/chats", status_code=303)


@router.post("/chats/{chat_id}/input")
def add_input(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    text = form.get("text", "").replace("\r\n", "\n")
    if not text.strip():
        raise HTTPException(400, "Вставьте текст")
    try:
        source = "config" if form.get("strict_config") == "yes" else form.get("source", "paste")
        item = service_of(request).add_input(chat_id, viewer.user.id, text, source)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    if request.headers.get("x-cleaner-back") == "advanced":
        return RedirectResponse(f"/chats/{chat_id}/advanced#item-{item.id}", status_code=303)
    if form.get("back") == "conversation":
        return RedirectResponse(f"/chats/{chat_id}#item-{item.id}", status_code=303)
    return RedirectResponse(f"/chats/{chat_id}/items/{item.id}", status_code=303)


@router.post("/chats/{chat_id}/upload")
def upload(request: Request, chat_id: str, upload: list[Upload] = Depends(get_upload), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    items = []
    batch = uuid.uuid4().hex
    try:
        while upload:
            file = upload[0]
            items.append(service_of(request).add_file(chat_id, viewer.user.id, file.filename, file.data, file.ocr_all,
                                                    strict_config=file.strict_config, reservation=file.reservation,
                                                    batch=batch, position=len(items) + 1, encoding=file.encoding,
                                                    csv_raw=file.csv_raw))
            upload.pop(0)                # зависимости больше не держат копию исходных bytes принятого задания
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    if request.headers.get("x-cleaner-back") == "advanced":
        return RedirectResponse(f"/chats/{chat_id}/advanced#item-{items[-1].id}", status_code=303)
    target = f"/chats/{chat_id}/items/{items[0].id}" if len(items) == 1 else f"/chats/{chat_id}/advanced"
    return RedirectResponse(target, status_code=303)


JOB_NAMES = {"file": "Извлечение файла", "text": "Очистка текста", "risk": "Проверка риска",
             "local": "Ответ локальной модели", "send": "Ответ облачной модели"}


def _my_jobs(request: Request, viewer: Viewer) -> list[dict]:
    repo = repo_of(request)
    tr = for_request(request)
    rows = []
    for pool in request.app.state.job_pools:
        for job in pool.owned(viewer.user.id):
            chat = repo.chat(job["chat_id"])
            if chat is None or chat.user_id != viewer.user.id:
                continue
            item = repo.item(chat.id, job["item_id"])
            rows.append(job | {"chat_title": display_chat(request, chat).title,
                               "name": tr(JOB_NAMES.get(job["kind"], "Обработка")),
                               "progress": progress_text(tr, item.meta) if item else ""})
    if rust is not None:
        return rust.job_positions(rows)
    rows.sort(key=lambda row: row["created_at"])
    positions = Counter()
    for row in rows:
        if row["status"] == "queued":
            pool = row["kind"] if row["kind"] in ("file", "send") else "general"
            positions[pool] += 1
            row["position"] = positions[pool]
    return rows


def _jobs_snapshot(request: Request, viewer: Viewer) -> dict:
    recent = repo_of(request).recent_batches(viewer.user.id)
    if rust is not None:
        batches, active = rust.job_batches(recent)
    else:
        batches = {}
        for row in recent:
            batches.setdefault(row["batch"], []).append(dict(row) | {"cancelled": (row["error"] or "").startswith("Отменено")})
        active = any(row["status"] in ("queued", "running") for row in recent)
    jobs = _my_jobs(request, viewer)
    active = bool(jobs) or active
    version = hashlib.sha256(json.dumps([jobs, batches], sort_keys=True).encode()).hexdigest()
    return dict(jobs=jobs, batches=batches, active=active, version=version)


@router.get("/jobs")
def my_jobs(request: Request, viewer: Viewer = Depends(get_viewer)) -> Response:
    return page(request, "jobs.html", viewer, **_jobs_snapshot(request, viewer))


@router.post("/jobs/batch/{batch}/cancel")
def cancel_batch(request: Request, batch: str, form=Depends(get_form), viewer: Viewer = Depends(get_viewer)):
    rows = repo_of(request).recent_batches(viewer.user.id, batch)
    ids = {row["id"] for row in rows if row["status"] == "queued"}
    for pool in request.app.state.job_pools:
        for job in pool.owned(viewer.user.id):
            if job["kind"] in ("file", "text") and job["item_id"] in ids:
                pool.cancel(job["id"], viewer.user.id)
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
    snapshot["batches"] = {key: Counter("cancelled" if r["cancelled"] else r["status"] for r in rows)
                           for key, rows in batches.items()}
    since = request.query_params.get("since")
    if since and since != snapshot["version"]:
        snapshot["html"] = page(request, "_job_list.html", viewer, jobs=snapshot["jobs"], batches=batches).body.decode()
    return JSONResponse(snapshot, headers={"Cache-Control": "no-store"})


@router.post("/jobs/{job_id}/cancel")
def cancel_job(request: Request, job_id: str, form: dict[str, str] = Depends(get_form),
               viewer: Viewer = Depends(get_viewer)) -> Response:
    for pool in request.app.state.job_pools:
        cancelled = pool.cancel(job_id, viewer.user.id)
        if cancelled is None:
            continue
        if not cancelled:
            raise HTTPException(409, "Обработка уже началась: отмена ожидающего задания недоступна")
        return RedirectResponse("/jobs", status_code=303)
    raise HTTPException(404, "Задание не найдено")


@router.post("/chats/{chat_id}/answer")
def add_answer(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    answer = form.get("answer", "").replace("\r\n", "\n")
    if not answer.strip():
        raise HTTPException(400, "Вставьте ответ модели")
    try:
        service = service_of(request)
        active = repo_of(request).manual_transfer(chat_id)
        transfer = form.get("transfer") or (active["id"] if active else "")
        if transfer:
            item = service.restore_transfer(chat_id, viewer.user.id, transfer, answer)
        else:
            item = service.add_answer(
                chat_id, viewer.user.id, answer, form.get("manual_receipt", ""),
                remembered_receipt=request.app.state.manual_copies.receipt(viewer.session.token_hash, chat_id),
            )
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    mode = "/advanced" if form.get("back") == "advanced" else ""
    return RedirectResponse(f"/chats/{chat_id}{mode}#item-{item.id}", status_code=303)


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
    text = form.get("text", "").replace("\r\n", "\n")
    if not text.strip():
        raise HTTPException(422, "Вставьте текст")
    try:
        service_of(request).replace_manual_text(chat_id, viewer.user.id, item_id, text, form.get("digest", ""),
                                                raw_digest=form.get("raw_digest") or None, revision=form.get("revision", ""))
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
