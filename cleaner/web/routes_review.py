"""Экран проверки, правки пользователя и таблица замен чата (FR-6, FR-1.6)."""
import base64
import re
from collections import Counter
from collections.abc import Callable, Mapping
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from cleaner.core.detect import orgs
from cleaner.core.detect.dictionary import INFLECTED_TYPES
from cleaner.core.entities import ops
from cleaner.core.match import find_forms
from cleaner.core.risk import KINDS
from cleaner.core.types import ChatState, EntityType, Policy
from cleaner.native import rust
from cleaner.service import EDIT_PREVIEW_VERSION, UNDOABLE, ChatService, EditPreview, EditRefused
from cleaner.storage import crypto
from cleaner.storage.repo import Item
from cleaner.web import render
from cleaner.web.deps import Viewer, get_admin, get_form, get_viewer, own_chat, page, repo_of, service_of, writable_chat
from cleaner.web.i18n import error_text, for_request, identity, progress_text
from cleaner.web.routes_chats import LAYER_LABELS, LAYER_NAMES, OCR_ALL, can_retry, extraction_ocr_pages, input_view
from cleaner.web.routes_chats import _unavailable, gateway_ready, layers_ran, shown_digest
from cleaner.service import last_included
from cleaner.web.routes_settings import DUPLICATE, POLICY_NAMES

router = APIRouter()
_ITEM_ID = re.compile(r"[0-9a-f]{32}")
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


def _type(form: dict[str, str]) -> EntityType:
    try:
        return EntityType(form.get("type", ""))
    except ValueError:
        raise HTTPException(400, "Неизвестный тип") from None


def _entities_query(type_: str, number: int, search: str = "") -> str:
    """Фильтр и страница таблицы замен в адресе — только код типа и номер, значений в адресе нет."""
    query = urlencode({key: value for key, value in (("type", type_), ("page", number if number > 1 else ""),
                                                       ("search", search)) if value})
    return f"?{query}" if query else ""


def _back(chat_id: str, form: dict[str, str]) -> str:
    """Возврат после правки: к экрану проверки текста, на страницу переноса вручную (back=manual — её «Очистить тексты
    чата заново»), иначе в таблицу замен — на ту же страницу с тем же фильтром. Адрес собирается здесь, не из формы:
    из поля back берутся только известные слово, код типа и число."""
    item_id = form.get("item_id", "")
    if _ITEM_ID.fullmatch(item_id):
        return f"/chats/{chat_id}/items/{item_id}"
    if form.get("back") == "manual":
        return f"/chats/{chat_id}/manual"
    back = parse_qs(form.get("back", ""))
    type_ = back.get("type", [""])[0]
    number = back.get("page", [""])[0]
    search = back.get("search", [""])[0]
    query = _entities_query(
        type_ if type_ in EntityType.__members__ else "", int(number) if number.isascii() and number.isdigit()
        and len(number) < 7 else 1, search if re.fullmatch(r"[A-Za-z0-9_=-]{1,1200}", search) else "",
    )
    return f"/chats/{chat_id}/entities{query}"


def _advice(type_name: str, policy: Policy, sources: list[str], *, tr=identity) -> str:
    """Что делать с заменой: снять, сменить тип — или это решение администратора."""
    if policy is Policy.BLOCK:
        return tr(
            "Тип «{type_name}» администратор велел блокировать: текст не выдаётся, пока фрагмент в нём. Ошибка "
            "распознавания — снимите замену; неверный тип — смените его в таблице замен; политику меняет администратор.",
            type_name=type_name,
        )
    if "manual" in sources:
        return tr("Скрыто решением пользователя в этом чате. Отменить — «Снять замену во всём чате».")
    if sources == ["dict"]:
        return tr(
            "Значение есть в словаре организации или шаблонах либо уже скрыто в этом чате. Не нужно скрывать — снимите "
            "замену; во всех чатах — администратор добавит его в «никогда не скрывать»."
        )
    return tr(
        "Ложное срабатывание — «Снять замену во всём чате»; неверный тип — «Сменить тип» в таблице замен; два написания "
        "одного значения — «Присоединить» там же."
    )


def _why(item: Item, state: ChatState, policies: Mapping[EntityType, Policy], *, tr=identity) -> dict[str, dict]:
    """Карточка «Почему скрыто» по каждому вхождению (FR-6.1): тип, источник, подтверждение формата, политика.
    Только коды и слова интерфейса — значений и оригиналов в ней нет (сущность — по замене)."""
    if rust is not None:
        types = {}
        for kind, label in render.TYPE_NAMES.items():
            policy = policies.get(kind, Policy.MASK)
            types[kind] = tr(label), policy, tr(POLICY_NAMES[policy])
        sources = {key: (tr(SOURCE_SHORT.get(key, label)), tr(label)) for key, label in render.SOURCE_NAMES.items()}
        return rust.review_reasons(item, state.entities, types, sources, tr(_SENIORITY), _advice, tr)
    why = {}
    for span in item.spans:
        entity = state.entities.get(span["entity_id"])
        if entity is None:
            continue
        key = f"{span['start']}:{span['end']}"
        entry = {"surrogate": span["surrogate"], "type": entity.type, "codes": span.get("sources", ()),
                 "validated": bool(span.get("validated")), "held": tuple(map(EntityType, span.get("held", ())))}
        codes = [code for code in render.SOURCE_NAMES if code in entry["codes"]]
        policy = policies.get(entry["type"], Policy.MASK)
        name = tr(render.TYPE_NAMES[entry["type"]])
        advice = _advice(name, policy, codes, tr=tr)
        # Находка «блокировать», скрытая во фрагменте под этой меткой (pipeline._held), держит выдачу и при другой
        # политике метки — карточка говорит, чья политика.
        held = sorted(tr(render.TYPE_NAMES[t]) for t in entry["held"] if policies.get(t) is Policy.BLOCK)
        if held and policy is not Policy.BLOCK:
            advice = tr(
                "Внутри фрагмента найдено значение типа «{types}», который администратор велел блокировать: "
                "текст не выдаётся, пока фрагмент в нём; политику меняет администратор.",
                types=tr("», «").join(held),
            )
        short: dict[str, list[str]] = {}            # слой 3 — два источника под одной меткой: подсказка называет оба
        for code in codes:
            short.setdefault(tr(SOURCE_SHORT.get(code, render.SOURCE_NAMES[code])), []).append(tr(render.SOURCE_NAMES[code]))
        why[key] = {
            "surrogate": entry["surrogate"], "type": name, "code": entry["type"].value, "sources": codes,
            "names": [tr(render.SOURCE_NAMES[code]) for code in codes], "validated": entry["validated"],
            "short": [(label, "; ".join(names)) for label, names in short.items()],
            "policy": tr(POLICY_NAMES[policy]), "advice": advice, "seniority": tr(_SENIORITY) if len(codes) > 1 else "",
        }
    return why


def _pages(numbers: list[int]) -> str:
    """«1–4, 7, 9»: у PDF на сотни страниц список номеров подряд иначе занял бы экран."""
    if rust is not None:
        return rust.page_runs(numbers)
    runs: list[list[int]] = []
    for number in numbers:
        if runs and number == runs[-1][-1] + 1:
            runs[-1].append(number)
        else:
            runs.append([number])
    return ", ".join(f"{run[0]}–{run[-1]}" if len(run) > 2 else ", ".join(map(str, run)) for run in runs)


def _extraction(item: Item, *, tr=identity) -> str:
    """Как получен текст PDF по страницам. Файл не хранится (FR-2.7): перераспознать страницу можно, только
    загрузив файл ещё раз — с отметкой распознавания всех страниц."""
    meta = item.meta
    if meta.get("kind") != "pdf" or not meta.get("pages"):
        return ""
    if rust is not None:
        ocr, layer, failed = rust.pdf_layers(meta)
    else:
        ocr = extraction_ocr_pages(meta)
        failed = sorted(set(meta.get("failed_pages", ())) | set(meta.get("unread_pages", ())))
        layer = [number for number in range(1, meta["pages"] + 1) if number not in ocr and number not in failed]
    parts = [tr("распознаванием — {pages}", pages=_pages(ocr))] if ocr else []
    if layer:
        parts.append(tr("из слоя текста файла — {pages}", pages=_pages(layer)))
    if failed:
        parts.append(tr("не распознаны — {pages}", pages=_pages(failed)))
    label = "PDF, {count} страница: {parts}." if meta["pages"] == 1 else "PDF, страниц — {count}: {parts}."
    text = tr(label, count=meta["pages"], parts="; ".join(parts))
    if layer and not meta.get("ocr_all"):
        text += " " + tr(
            "Если в оригинале не хватает текста с картинок или слой текста нечитаем — загрузите файл ещё раз "
            "с отметкой «{ocr_all}».", ocr_all=tr(OCR_ALL),
        )
    return text


def _warnings(item: Item, *, tr=identity) -> list[str]:
    """Предупреждения экрана проверки о происхождении текста и о слоях (FR-2.5, FR-6.7). «Извлечено частично» —
    содержимое файла, которое не попало в текст или могло не попасть."""
    warnings = []
    if missing := item.meta.get("omissions"):
        from cleaner.web.routes_chats import partial_extraction
        warnings.append(tr("Не включены в текст") + " — " + partial_extraction({"omissions": missing}, tr=tr))
    if count := item.meta.get("uncached_formulas"):
        warnings.append(tr("Формул без сохранённого результата: {count}. Пересчитайте формулы, сохраните книгу в Excel и загрузите снова.", count=count))
    if columns := item.meta.get("formatted_columns"):
        from openpyxl.utils import get_column_letter
        warnings.append(tr(
            "Столбцы с процентами или ведущими нулями: {columns}. Сверьте отображаемые значения в Excel или выгрузите их в CSV.",
            columns=", ".join(get_column_letter(column) for column in columns),
        ))
    if item.meta.get("ambiguous_encoding"):
        warnings.append(tr("Кодировка определена неоднозначно. Сверьте текст с оригиналом и при необходимости загрузите файл с выбранной кодировкой."))
    if item.meta.get("truncated_utf8"):
        warnings.append(tr("Файл обрывается внутри символа UTF-8. Сверьте конец текста с оригиналом."))
    if item.meta.get("edited"):
        warnings.append(tr("Извлечённый текст изменён вручную. Номера страниц относятся к исходному файлу."))
    if pages := extraction_ocr_pages(item.meta):
        warnings.append(tr(
            "Текст получен распознаванием изображения (страницы: {pages}). "
            "Распознавание ошибается в именах и числах — проверьте замены особенно внимательно.",
            pages=_pages(pages),
        ))
    if item.meta.get("unread_pages"):
        warnings.append(tr(
            "Извлечено частично. На страницах {pages} распознавание не нашло текста: их содержимое в очищенный текст не попало.",
            pages=_pages(item.meta["unread_pages"]),
        ))
    if item.meta.get("failed_pages"):
        warnings.append(tr(
            "Извлечено частично. Страницы {pages} распознать не удалось: их содержимое в очищенный текст не попало. "
            "Загрузите файл ещё раз или сверьте эти страницы с файлом.", pages=_pages(item.meta["failed_pages"]),
        ))
    if item.meta.get("numeric_conflicts"):
        warnings.append(tr("Числа в распознавании и текстовом слое расходятся на страницах {pages}. Сверьте их с исходным PDF.",
                           pages=_pages(item.meta["numeric_conflicts"])))
    if item.meta.get("doubtful_pages"):
        warnings.append(tr(
            "Извлечено частично. Распознавание не дало текста на страницах {pages}. "
            "Использован только текстовый слой. Сверьте эти страницы с файлом.",
            pages=_pages(item.meta["doubtful_pages"]),
        ))
    if item.meta.get("hidden_sheets"):          # только число: имена листов — данные пользователя, а meta не шифруется
        warnings.append(tr(
            "Извлечено частично. Скрытые листы книги ({count}) не извлечены: их содержимое в очищенный текст не попало. "
            "Если оно нужно — покажите листы в Excel и загрузите файл снова.", count=item.meta["hidden_sheets"],
        ))
    if item.meta.get("images"):
        warnings.append(tr(
            "Встроенных изображений в документе — {count}: текст на них не распознаётся и в очищенный текст не попал. "
            "Если на них есть нужный текст — сохраните документ как PDF и загрузите его с отметкой «{ocr_all}».",
            count=item.meta["images"], ocr_all=tr(OCR_ALL),
        ))
    if count := item.meta.get("omitted_attachments"):
        warnings.append(tr(
            "Вложений письма вне очищенного текста — {count}. Загрузите нужные вложения отдельными файлами.", count=count,
        ))
    return warnings


def _layer_notes(item: Item, *, tr=identity) -> list[str]:
    warnings = []
    ran = item.meta.get("layers")
    if ran is None:             # текст очищен до появления слоёв 4 и 5 (этап 1): выключенными они не были (m-12)
        return warnings
    for layer, label in LAYER_NAMES.items():
        if layer not in ran:
            layer_name = tr(label)
            warnings.append(tr(
                "Переключатель «{label}» ({layer_name}) был выключен: для этого текста "
                "слой не выполнялся. Если он нужен — включите переключатель в шапке чата и нажмите «Очистить заново "
                "всеми включёнными слоями».", label=tr(LAYER_LABELS[layer]), layer_name=layer_name[0].lower() + layer_name[1:],
            ))
    return warnings


def _opened(text: str, state: ChatState) -> int:
    """Сколько значений, с которых в этом чате снята замена, стоит открытыми в очищенном тексте. Проверка утечек их
    намеренно пропускает (раздел 8), поэтому её зелёный итог не говорит, что открытых значений нет. Ищутся так же, как
    их вырезает она, — целыми словами."""
    return len({value for _, _, value in find_forms(text, [(value, "letters", value) for value in ops.unmasked(state)])})


def _version(form: dict[str, str]) -> int | str | None:
    """Версия чата, для которой показан предпросмотр; без поля — правка напрямую, без сверки (прежние формы, тесты)."""
    raw = form.get("version", "")
    if not raw:
        return None
    if EDIT_PREVIEW_VERSION.fullmatch(raw):
        return raw
    if not raw.isascii() or not raw.isdigit() or len(raw) > 18:
        raise HTTPException(400, "Неверная версия чата")
    return int(raw)


def _edit(
    request: Request, chat_id: str, viewer: Viewer, form: dict[str, str],
    action: Callable[..., EditPreview | None], what: Callable[[], str] = lambda: "",
) -> Response:
    """Правка — или её предпросмотр, если адрес кончается на /preview: та же работа без записи (ChatService._edit,
    dry). Предпросмотр — ответ на POST, а не страница по GET: значение правки (выделенный фрагмент) — оригинал, и в
    адресе ему не место. Подтверждение повторяет поля формы и добавляет версию чата: изменился чат — отказ."""
    chat = own_chat(request, chat_id, viewer)
    dry = request.url.path.endswith("/preview")
    target = request.url.path.removesuffix("/preview")
    example = None
    try:
        preview = action(service_of(request), version=_version(form), dry=dry)
        title = what() if dry else ""
        if preview is not None and target.endswith("/restore-value"):
            entity_id = request.path_params["entity_id"]
            state, _ = repo_of(request).load_state(chat_id)
            example = (_labels(state, entity_id), state.entities[entity_id].restore_value, form.get("value", "").strip())
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Сущность не найдена") from None
    if preview is None:
        if form.get("repeat_risk") == "yes" and request.url.path.endswith("/mask"):
            try:
                service_of(request).check_risk(chat_id, viewer.user.id, form.get("item_id", ""))
            except EditRefused as exc:
                raise HTTPException(409, str(exc)) from None
            except KeyError:
                raise HTTPException(404, "Текст не найден") from None
        return RedirectResponse(_back(chat_id, form), status_code=303)
    fields = [(key, value) for key, value in form.items() if key not in ("csrf", "version")]
    return page(
        request, "edit_preview.html", viewer, chat=chat, preview=preview, what=title, fields=fields,
        target=target, back=_back(chat_id, form), example=example,
        totals={key: sum(getattr(t, key) for t in preview.texts) for key in ("hidden", "opened", "relabeled", "exposed")},
        sent=[t.seq for t in preview.texts if t.sent], undoable=not target.endswith("/undo"),
    )


def _labels(state: ChatState, entity_id: str, *, tr=identity) -> str:
    """Замены сущности для заголовка предпросмотра — метки, не значения."""
    return ", ".join(render.surrogates_by_entity(state).get(entity_id, [])) or tr("сущность")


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
    if rust is not None:
        fragments = rust.review_fragments(item, why)
    else:
        fragments, seen = [], set()
        for span in sorted(item.spans, key=lambda s: s["start"]):
            value = item.original[span["start"]:span["end"]]
            entity = state.entities.get(span["entity_id"])
            if entity is None:
                continue
            detail = why[f"{span['start']}:{span['end']}"]
            occurrence = (value, span["surrogate"], tuple(detail["sources"]), detail["validated"])
            if occurrence in seen:
                continue
            seen.add(occurrence)
            fragments.append({
                "value": value, "surrogate": span["surrogate"], "type": tr(render.TYPE_NAMES[entity.type]), "why": detail,
            })
    blocked = render.blocked_at(entry.blocked)
    notices = Counter(notice["code"] for notice in item.notices)
    sanitized = item.sanitized or ""
    original_marks = render.original_marks(item, state, blocked, tr=tr)
    sanitized_marks = render.sanitized_marks(item, state, entry.leaks, blocked, tr=tr)
    opened_marks = (render.opened_marks(item.original, state, original_marks, tr=tr),
                    render.opened_marks(sanitized, state, sanitized_marks, tr=tr))
    # Легенда в сводке — типы этого текста с числом замен (они же кнопки-фильтры: отдельного ряда значков типов нет),
    # затем состояния, которые тоже выделены цветом.
    counts = {tr(label): count for label, count in render.summary(item, state)}
    legend = list(dict.fromkeys((f"t-{w['code']}", w["type"], counts.get(w["type"], 0))
                                for w in sorted(why.values(), key=lambda w: w["code"])))
    if blocked:
        legend.append(("blocked", tr("блокировка по политике"), 0))
    if entry.leaks:
        legend.append(("leak", tr("оригинал в очищенном"), 0))
    if any(opened_marks):
        legend.append(("opened", tr(render.OPENED).lower(), 0))
    sources = [(code, tr(label)) for code, label in render.SOURCE_NAMES.items()
               if any(code in w["sources"] for w in why.values())]
    repo = repo_of(request)
    items = repo.items(chat_id)
    last = last_included(items)
    if rust is not None:
        unchecked = rust.unchecked_items(items, item_id, item.seq)
        hints, splits, secrets = rust.review_suggestions(item, state, names, (
            tr("Номер рядом с валютой или единицей измерения. Проверьте сумму."),
            tr("Разные правовые формы под одной меткой"), tr("Секрет"),
        ))
    else:
        unchecked = [i for i in items if i.kind == "input" and i.status == "done" and not i.excluded
                     and not i.reviewed_at and i.id != item_id]
        # «К следующему непроверенному» идёт по порядку чата и после последнего возвращается к первому.
        unchecked.sort(key=lambda i: i.seq < item.seq)
        hints = []
        grouped = {}
        for span in item.spans:
            entity = state.entities.get(span["entity_id"])
            if entity is None:
                continue
            if entity.type is EntityType.ORG:
                grouped.setdefault(entity.id, []).append(item.original[span["start"]:span["end"]])
            elif entity.type in (EntityType.INN, EntityType.OGRN, EntityType.CARD) and re.match(
                    r"\s*(?:₽|€|\$|руб|долл|евро|кг\b|шт\b|км\b|м²|тонн)", item.original[span["end"]:span["end"] + 20], re.I):
                hints.append((span["surrogate"] + " · " + tr("Номер рядом с валютой или единицей измерения. Проверьте сумму."),
                              f"#occurrence-{span['start']}:{span['end']}"))
        for forms in grouped.values():
            if orgs.legal_forms_differ(forms):
                hints.append((tr("Разные правовые формы под одной меткой") + " · " + " / ".join(dict.fromkeys(forms)), "#split"))
        splits = [
            (f"{span['start']}:{span['end']}", span["surrogate"], item.original[span["start"]:span["end"]], span["start"] + 1)
            for span in item.spans if not state.written and span["entity_id"] in state.entities
            and (state.entities[span["entity_id"]].type is EntityType.PERSON or (
                state.entities[span["entity_id"]].type is EntityType.ORG
                and orgs.legal_forms_differ(state.entities[span["entity_id"]].forms)
            ))
        ]
        secrets = [(entity.id, names.get(entity.id, [tr("Секрет")])[0]) for entity in state.entities.values()
                   if entity.type is EntityType.SECRET and any(s["entity_id"] == entity.id for s in item.spans)]
    risk = repo.item_risk(chat_id, item_id) if item.risk_status == "done" else None
    clues = {}
    if risk and rust is not None:
        clues = rust.risk_clues(item.original, sanitized, [(s["start"], s["end"], len(s["surrogate"])) for s in item.spans],
                                [g["clue"] for g in risk["guesses"] if g.get("clue")])
    elif risk:
        # Only unchanged intervals can be mapped to an original without crossing a replacement.
        original_start = clean_start = 0
        for span in [*item.spans, {"start": len(item.original), "end": len(item.original), "surrogate": ""}]:
            part = item.original[original_start:span["start"]]
            if sanitized.startswith(part, clean_start):
                for guess in risk["guesses"]:
                    clue = guess.get("clue")
                    if clue:
                        places = clues.setdefault(clue, [])
                        offset = part.find(clue)
                        while offset >= 0 and len(places) < 30:
                            position = original_start + offset
                            places.append(position + 1 - item.original.count("\r\n", 0, position))
                            offset = part.find(clue, offset + len(clue))
            original_start = span["end"]
            clean_start += len(part) + len(span["surrogate"])
    next_review = repo.next_ready_input(chat_id, item.seq)
    provider_id, model = repo.chat_provider(chat_id)
    unavailable = _unavailable(request, provider_id, model)
    bounds = item.meta.get("page_bounds", ())
    pdf_pages, gaps = [], []
    if bounds and rust is not None:
        pdf_pages, gaps = rust.pdf_navigation(item.original, item.meta)
    elif bounds:
        offsets = {}
        previous = position = 0
        for number, start, _ in bounds:
            position += len(item.original[previous:start].encode("utf-16-le")) // 2
            offsets[number] = position
            previous = start
        incomplete = set(item.meta.get("unread_pages", ())) | set(item.meta.get("failed_pages", ())) | set(
            item.meta.get("doubtful_pages", ())
        )
        ocr = set(extraction_ocr_pages(item.meta))
        following = len(item.original.encode("utf-16-le")) // 2 - 1
        for number in range(item.meta["pages"], 0, -1):
            offset = offsets.get(number)
            if offset is not None:
                following = offset
            if number in incomplete:
                gaps.append(following)
            pdf_pages.append({"number": number, "offset": offset, "gap": number in incomplete, "ocr": number in ocr})
    repo, service = repo_of(request), service_of(request)
    with repo.lock:
        gold, contexts = service.gold_defaults(chat_id, item)
        revision = repo.gold_item_revision(chat_id, item.id, item.original)
    return page(
        request, "review.html", viewer, gold=gold, contexts=contexts,
        gold_digest=service.gold_digest(item, state, revision), chat=chat, item=item, deliverable=entry.deliverable,
        leaks=len(entry.leaks), blocked=len(entry.blocked), opened=_opened(sanitized, state),
        layers_ran=layers_ran(item), readiness=entry.readiness, shown=shown_digest(item),
        original=render.highlight(item.original, original_marks + opened_marks[0]),
        sanitized=render.highlight(sanitized, sanitized_marks + opened_marks[1]),
        fragments=fragments, why=why, legend=legend, sources=sources,
        # Предложение «Сохранить как эталон?» — сразу после «Отметить проверенным» (идея «Сбор собственного эталона…»).
        offer_gold=request.query_params.get("offer") == "gold" and entry.readiness == "reviewed",
        notices=[(tr(_NOTICES[code]) if code in _NOTICES else code, count) for code, count in notices.items()],
        exposed=[", ".join(names.get(entity_id, ["?"])) for entity_id in item.exposed],
        types=render.TYPE_NAMES, pending=False, retry=can_retry(item), warnings=_warnings(item, tr=tr), layer_notes=_layer_notes(item, tr=tr),
        extraction=_extraction(item, tr=tr),
        risk=risk, risk_kinds=KINDS, clues=clues, hints=hints, unchecked=unchecked, gateway=gateway_ready(request),
        can_transfer=last is not None and last.kind == "input", stale=entry.stale,
        undo=repo_of(request).undo_action(chat_id), undo_names=UNDOABLE, next_review=next_review,
        transfer="send" if provider_id and not unavailable else "manual", transfer_note=unavailable,
        pdf_pages=pdf_pages[::-1], gap_offsets=list(dict.fromkeys(reversed(gaps))),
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
        service_of(request).save_gold(
            chat_id, viewer.user.id, item_id, scenario=form.get("scenario"), shown=form.get("gold_digest"),
            checks=tuple(key for key, _ in CHECKS if form.get(key) == "yes")
            if "gold_digest" in form or any(key in form for key, _ in CHECKS) else None,
            purpose=form.get("purpose", ""), source=form["source"].strip() if "source" in form else None,
            secret_contexts={key.removeprefix("secret-"): value for key, value in form.items() if key.startswith("secret-")},
        )
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    return RedirectResponse(f"/chats/{chat_id}/items/{item_id}", status_code=303)


@router.post("/chats/{chat_id}/entities/split/preview")
@router.post("/chats/{chat_id}/entities/split")
def split_person(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                 viewer: Viewer = Depends(get_viewer)) -> Response:
    selected = {key.removeprefix("at:") for key in form if key.startswith("at:")}
    value = form.get("value", "").strip()
    return _edit(request, chat_id, viewer, form, lambda service, **options: service.split_person(
        chat_id, viewer.user.id, form.get("item_id", ""), selected, value, **options,
    ), lambda: for_request(request)("Отдельная замена: {name}", name=value))


@router.post("/chats/{chat_id}/mask")
@router.post("/chats/{chat_id}/mask/preview")
def mask(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    tr = for_request(request)
    return _edit(request, chat_id, viewer, form, lambda service, **edit: service.mask_value(
        chat_id, viewer.user.id, form.get("item_id", ""), form.get("value", ""), _type(form), **edit
    ), lambda: tr("Скрывать во всём чате «{value}» как «{type_name}»",
                  value=form.get("value", "").strip(), type_name=tr(render.TYPE_NAMES[_type(form)])))


@router.post("/chats/{chat_id}/unmask")
@router.post("/chats/{chat_id}/unmask/preview")
def unmask(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, lambda service, **edit: service.unmask(
        chat_id, viewer.user.id, [form.get("value", "")], **edit
    ), lambda: for_request(request)("Снять замену во всём чате с «{value}»", value=form.get("value", "").strip()))


@router.post("/chats/{chat_id}/undo")
@router.post("/chats/{chat_id}/undo/preview")
def undo(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Отмена последней правки — тоже через предпросмотр: она так же пересчитывает все тексты чата."""
    def what() -> str:
        last = repo_of(request).undo_action(chat_id)
        tr = for_request(request)
        return tr("Отменить последнюю правку: {action}", action=tr(UNDOABLE.get(last[0], "")) if last else "")

    return _edit(request, chat_id, viewer, form, lambda service, **edit: service.undo(chat_id, viewer.user.id, **edit), what)


@router.post("/chats/{chat_id}/refresh")
def refresh(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, lambda service, **_: service.refresh(chat_id, viewer.user.id))


@router.post("/chats/{chat_id}/entities/search")
def search_entities(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                    viewer: Viewer = Depends(get_viewer)) -> Response:
    own_chat(request, chat_id, viewer)
    type_ = _type(form).value if form.get("type") else ""
    value = form.get("search", "").strip()
    if len(value) > 200:
        raise HTTPException(422, "Поиск ограничен 200 знаками")
    token = ""
    if value:
        secret = repo_of(request).chat_secret(chat_id)
        token = base64.urlsafe_b64encode(crypto.seal_token(secret, value.encode(), f"entities-search:{chat_id}")).decode()
    return RedirectResponse(f"/chats/{chat_id}/entities" + _entities_query(type_, 1, token), status_code=303)


def _entity_page(state, items, shown_type, search, raw):
    if rust is not None:
        return rust.entity_page(state, items, render.TYPE_NAMES, shown_type or "", search, raw, ENTITIES_PAGE)
    names = render.surrogates_by_entity(state)
    counts = Counter(span["entity_id"] for item in items if item.kind == "input" for span in item.spans)
    split_forms: dict[str, list[str]] = {}
    for item in items:
        selected = state.person_splits.get(item.id)
        if selected:
            for span in item.spans:
                if f"{span['start']}:{span['end']}" in selected:
                    value = item.original[span["start"]:span["end"]]
                    variants = split_forms.setdefault(span["entity_id"], [])
                    if value not in variants:
                        variants.append(value)
    ordered = sorted(state.entities.values(), key=lambda e: (e.type.value, e.number))
    by_type = Counter(e.type for e in ordered)
    chosen = [e for e in ordered if shown_type is None or e.type is shown_type]
    if search:
        needle = search.casefold()
        chosen = [e for e in chosen if any(needle in value.casefold()
                                           for value in (e.restore_value, *e.forms, *split_forms.get(e.id, ()),
                                                         *names.get(e.id, ())))]
    pages = max(1, -(-len(chosen) // ENTITIES_PAGE))
    number = min(pages, max(1, int(raw))) if raw.isascii() and raw.isdigit() and len(raw) < 7 else 1
    shown = chosen[(number - 1) * ENTITIES_PAGE:number * ENTITIES_PAGE]
    uses = {e.id: [] for e in shown}
    for item in items:
        if item.kind != "input":
            continue
        seen = set()
        for index, span in enumerate(item.spans):
            owner = span["entity_id"]
            if owner in uses and owner not in seen:
                seen.add(owner)
                left = item.spans[index - 1]["end"] if index else 0
                right = item.spans[index + 1]["start"] if index + 1 < len(item.spans) else len(item.original)
                fragment = item.original[max(left, span["start"] - 30):min(right, span["end"] + 30, span["start"] + 120)]
                uses[owner].append((item.id, item.seq, f"{span['start']}:{span['end']}", fragment))
    rows = [
        {
            "id": e.id, "type": e.type, "type_name": render.TYPE_NAMES[e.type], "surrogates": names.get(e.id, []),
            "restore_value": e.restore_value, "forms": [*e.forms, *split_forms.get(e.id, ())],
            "uses": uses[e.id],
            "count": counts[e.id], "peers": by_type[e.type] > 1, "separated": e.key.startswith("occurrence:"),
        }
        for e in shown
    ]
    # Кандидаты на объединение — один список на тип для всей страницы (O(n), а не список в каждой строке): замены
    # каждой сущности типа, подписанные её значением при восстановлении, — оно и так видно в этой таблице.
    peers = {
        type_: [(text, e.restore_value) for e in ordered if e.type is type_ for text in names.get(e.id, [])]
        for type_ in dict.fromkeys(row["type"] for row in rows if row["peers"])
    }
    return dict(rows=rows, peers=peers, present=[(t, render.TYPE_NAMES[t], by_type[t]) for t in by_type],
                total=len(ordered), chosen=len(chosen), first=(number - 1) * ENTITIES_PAGE + 1, number=number, pages=pages)


@router.get("/chats/{chat_id}/entities")
def entities(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    chat = own_chat(request, chat_id, viewer)
    # Таблице нужны состояние и замены текстов, а не вид чата: проверка утечек и восстановление ответов ей ни к чему.
    repo = repo_of(request)
    state, _ = repo.load_state(chat_id)
    items = repo.items(chat_id)
    # Фильтр по типу и страница — в адресе (коды и номер, не значения); неизвестный тип — отказ, номер — в пределах.
    code = request.query_params.get("type", "")
    shown_type = _type({"type": code}) if code else None
    token = request.query_params.get("search", "")
    search = ""
    if token:
        if not re.fullmatch(r"[A-Za-z0-9_=-]{1,1200}", token):
            raise HTTPException(422, "Неверный фильтр поиска")
        try:
            blob = base64.b64decode(token, altchars=b"-_", validate=True)
            search = crypto.unseal_token(repo.chat_secret(chat_id), blob, f"entities-search:{chat_id}").decode()
        except (ValueError, crypto.CryptoError):
            raise HTTPException(422, "Неверный фильтр поиска") from None
    table = _entity_page(state, items, shown_type, search, request.query_params.get("page", "1"))
    return page(
        request, "entities.html", viewer, chat=chat, types=render.TYPE_NAMES, shown_type=shown_type, **table,
        query=lambda target: _entities_query(code, target, token),
        back=_entities_query(code, table["number"], token).lstrip("?"),
        search=search, search_token=token,
        undo=repo.undo_action(chat_id), undo_names=UNDOABLE,
    )


@router.post("/chats/{chat_id}/entities/merge")
@router.post("/chats/{chat_id}/entities/merge/preview")
def merge(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    # Присоединяемая сущность — по её замене (поле со списком кандидатов): тот же ли тип, проверяет ChatService.merge.
    def action(service: ChatService, **edit: object) -> EditPreview | None:
        surrogate = repo_of(request).load_state(chat_id)[0].surrogates.get(form.get("surrogate", "").strip())
        if surrogate is None:
            raise EditRefused("такой замены в таблице чата нет")
        return service.merge(chat_id, viewer.user.id, form.get("keep", ""), surrogate.entity_id, **edit)

    def what() -> str:
        state = repo_of(request).load_state(chat_id)[0]
        tr = for_request(request)
        return tr("Присоединить {surrogate} к {labels}", surrogate=form.get("surrogate", "").strip(),
                  labels=_labels(state, form.get("keep", ""), tr=tr))

    return _edit(request, chat_id, viewer, form, action, what)


@router.post("/chats/{chat_id}/entities/{entity_id}/retype")
@router.post("/chats/{chat_id}/entities/{entity_id}/retype/preview")
def retype(request: Request, chat_id: str, entity_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    tr = for_request(request)
    return _edit(request, chat_id, viewer, form, lambda service, **edit: service.retype(
        chat_id, viewer.user.id, entity_id, _type(form), **edit
    ), lambda: tr("Сменить тип {labels} на «{type_name}»",
                  labels=_labels(repo_of(request).load_state(chat_id)[0], entity_id, tr=tr),
                  type_name=tr(render.TYPE_NAMES[_type(form)])))


@router.post("/chats/{chat_id}/entities/{entity_id}/restore-value/preview")
@router.post("/chats/{chat_id}/entities/{entity_id}/restore-value")
def restore_value(request: Request, chat_id: str, entity_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    return _edit(request, chat_id, viewer, form, lambda service, **edit: service.set_restore_value(
        chat_id, viewer.user.id, entity_id, form.get("value", ""), **edit
    ))


@router.post("/chats/{chat_id}/entities/{entity_id}/unmask")
@router.post("/chats/{chat_id}/entities/{entity_id}/unmask/preview")
def unmask_entity(request: Request, chat_id: str, entity_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    def action(service: ChatService, **edit: object) -> EditPreview | None:
        entity = repo_of(request).load_state(chat_id)[0].entities[entity_id]        # KeyError — 404
        if entity.key.startswith("occurrence:"):
            raise EditRefused("Для отдельного вхождения снятие замены недоступно. Сначала отмените разделение или объедините его.")
        return service.unmask(chat_id, viewer.user.id, entity.forms or [entity.restore_value], **edit)

    tr = for_request(request)
    return _edit(request, chat_id, viewer, form, action, lambda: tr(
        "Снять замену {labels} во всём чате", labels=_labels(repo_of(request).load_state(chat_id)[0], entity_id, tr=tr),
    ))


@router.post("/chats/{chat_id}/dictionary")
def to_dictionary(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_admin)) -> Response:
    own_chat(request, chat_id, viewer)
    list_, value = form.get("list", ""), form.get("value", "").strip()
    if list_ not in ("always", "never") or not value:
        raise HTTPException(400, "Укажите значение и список")
    repo = repo_of(request)
    if repo.in_dictionary(list_, value):
        raise HTTPException(400, DUPLICATE)
    type_ = _type(form) if list_ == "always" else None
    try:
        repo.add_dictionary(list_, value, type_, inflect=form.get("inflect") == "1" and type_ in INFLECTED_TYPES)
    except ValueError:
        raise HTTPException(400, DUPLICATE) from None
    repo.audit("dictionary_changed", viewer.user.id, chat_id, action="add", list=list_)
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
