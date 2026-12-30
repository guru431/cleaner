"""Облачная модель и локальная вместо облачной (FR-8, FR-9.4): выбор подключения, экран подтверждения,
поток ответа событиями сервера, остановка."""
import asyncio
import json
import threading
from collections import OrderedDict
from collections.abc import AsyncIterator, Iterable
from datetime import timedelta
from time import monotonic

import anyio
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response, StreamingResponse

from cleaner.core.restore import StreamRestorer
from cleaner.native import rust
from cleaner.service import EditRefused, Preview, SendRefused, _example
from cleaner.web import render
from cleaner.web.deps import Viewer, get_form, get_viewer, own_chat, page, repo_of, service_of, writable_chat
from cleaner.web.i18n import error_text, for_request, identity
from cleaner.web.jobs import MAX_WAIT

router = APIRouter()
_TICK = 1.0           # как часто поток ответа показывает новые фрагменты, секунды: каждый показ — восстановление префикса


class ManualCopies:
    """Последний явно скопированный запрос чата в этой сессии. В памяти только шифрованная квитанция."""

    def __init__(self, clock):
        self.clock = clock
        self.lock = threading.Lock()
        self.copies = rust.ManualCopies() if rust is not None else OrderedDict()

    def remember(self, session: str, chat_id: str, receipt: str) -> None:
        key = session, chat_id
        with self.lock:
            if rust is not None:
                self.copies.remember(self.clock.now().timestamp(), session, chat_id, receipt)
                return
            self.copies[key] = (self.clock.now() + timedelta(hours=24), receipt)
            self.copies.move_to_end(key)
            if len(self.copies) > 1024:
                self.copies.popitem(last=False)

    def receipt(self, session: str, chat_id: str) -> str:
        key = session, chat_id
        with self.lock:
            if rust is not None:
                return self.copies.receipt(self.clock.now().timestamp(), session, chat_id)
            entry = self.copies.get(key)
            if entry is None:
                return ""
            if entry[0] <= self.clock.now():
                del self.copies[key]
                return ""
            return entry[1]


@router.post("/chats/{chat_id}/provider")
def choose(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-8.3: подключение и модель чата; пустой выбор — ручной режим."""
    writable_chat(request, chat_id, viewer)
    provider_id, _, model = form.get("choice", "").partition("|")
    try:
        service_of(request).set_provider(chat_id, provider_id or None, model)
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    return RedirectResponse(f"/chats/{chat_id}/advanced", status_code=303)


def _numbers(values: Iterable[str]) -> set[int]:
    if rust is not None:
        return rust.request_numbers(list(values))
    return {int(value) for value in values if value.isascii() and value.isdigit() and len(value) < 10}


def _exclude(request: Request, chat_id: str) -> frozenset[int]:
    """Исключённые пользователем элементы — запомненные в чате (раздел 10.1): отметку ставят «Состав запроса»
    и переключатель в ленте, и она действует на следующих ходах, пока её не снимут. Новые элементы входят."""
    return repo_of(request).excluded_seqs(chat_id)


def _glued(preview: Preview) -> list[int]:
    """Исключённые ответы модели, вокруг которых остались два вопроса: они склеятся в одно сообщение (раздел 10.1)."""
    dialogue = [(seq, role) for seq, role, _ in preview.candidates if role != "system"]
    glued = []
    for index, (seq, role) in enumerate(dialogue):
        if role != "assistant" or seq not in preview.excluded:
            continue
        before = [r for s, r in dialogue[:index] if s not in preview.excluded]
        after = [r for s, r in dialogue[index + 1:] if s not in preview.excluded]
        if before[-1:] == ["user"] and after[:1] == ["user"]:
            glued.append(seq)
    return glued


def _request(preview: Preview, items, *, tr=identity) -> dict[str, object]:
    """Общее экранам отправки и переноса вручную: выбор состава, исключённое, итоговый объём и сам запрос."""
    from cleaner.web.routes_chats import partial_extraction
    if rust is not None:
        choices = rust.request_choices(preview, items, render.ROLE_NAMES, partial_extraction, tr)
    else:
        by_seq = {i.seq: i for i in items}
        ready = preview.outgoing and preview.outgoing.sendable and not preview.stale
        picks = [
            {"seq": seq, "role": tr(render.ROLE_NAMES[role]), "chars": chars, "clean": len(preview.elements[seq]) if seq in preview.elements else None,
             "on": seq not in preview.excluded, "item": by_seq.get(seq),
             "fragment": preview.elements.get(seq, "")[:240] if ready else "",
             "partial": partial_extraction(by_seq[seq].meta, tr=tr) if seq in by_seq and seq not in preview.excluded else ""}
            for seq, role, chars in sorted(preview.candidates, key=lambda row: row[1] != "system")
        ]
        choices = {
            "picks": picks, "excluded": [p for p in picks if not p["on"]], "glued": _glued(preview),
            "shown": ",".join(str(p["seq"]) for p in picks), "exclude": ",".join(map(str, preview.excluded)),
        }
    common = choices | {
        "change_example": _example,
        "skipped": [(seq, tr(reason)) for seq, reason in preview.skipped],
        "refused": error_text(tr, preview.refused).rstrip("."),
    }
    outgoing = preview.outgoing
    if outgoing is None:
        return common | {"outgoing": None, "sendable": False, "leaks": 0, "blocked": 0}
    context = outgoing.context

    def marked(number: int, text: str):
        return render.highlight(text, render.leak_marks([leak for index, leak in outgoing.leaks if index == number], tr=tr))

    return common | {
        "outgoing": outgoing, "system": marked(-1, context.system),
        "messages": [(message.role, marked(number, message.text)) for number, message in enumerate(context.messages)],
        "sendable": outgoing.sendable, "leaks": len(outgoing.leaks), "blocked": outgoing.blocked,
        "total": sum(len(text) for text in context.texts()), "count": len(context.messages),
    }


@router.get("/chats/{chat_id}/send")
def confirm(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-8.4: экран подтверждения показывает ровно то, что уйдёт, и что в запрос не вошло. Состав можно сократить
    (раздел 10.1): отправка — только кнопкой после пересборки, с отпечатком этого состава."""
    chat = writable_chat(request, chat_id, viewer)
    try:
        preview = service_of(request).outgoing(chat_id, _exclude(request, chat_id))
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    shown = _request(preview, repo_of(request).items(chat_id), tr=for_request(request))
    outgoing = preview.outgoing
    return page(
        request, "send.html", viewer, chat=chat, provider=preview.provider,
        model=outgoing.context.model if outgoing else "", digest=outgoing.context.digest() if outgoing else "",
        back="send", request_changes=service_of(request).request_changes(chat_id, preview), **shown,
    )


@router.get("/chats/{chat_id}/manual")
def manual(request: Request, chat_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """Перенос вручную (сценарий 5.1): весь очищенный диалог одним текстом с ролями и служебной инструкцией — тот же
    запрос и та же проверка утечек, что у отправки по API (SEC-2). При находке или блокировке копирования нет; нет его
    и когда сборка выдала бы новые замены (stale): страница предлагает очистить тексты чата заново."""
    chat = writable_chat(request, chat_id, viewer)
    try:
        preview = service_of(request).manual(chat_id, _exclude(request, chat_id))
    except EditRefused as exc:
        # Собрать нечего (последним стоит ответ, текст ещё очищается): страница с причиной, а не «Ошибка 409».
        preview = Preview(None, None, [], refused=str(exc))
    tr = for_request(request)
    shown = _request(preview, repo_of(request).items(chat_id), tr=tr)
    outgoing = preview.outgoing
    text = None
    if outgoing is not None and not preview.stale:
        context = outgoing.context
        parts = [render.dialogue_heading("system", tr=tr) + context.system]
        parts += [render.dialogue_heading(m.role, tr=tr) + m.text for m in context.messages]
        shown["total"] = len("\n\n".join(parts).replace("\r\n", "\n"))
        text = render.dialogue(context.system, [(m.role, m.text) for m in context.messages], outgoing.leaks, tr=tr)
    return page(
        request, "manual.html", viewer, chat=chat, text=text, stale=preview.stale, back="manual",
        manual_receipt=preview.manual_receipt, request_changes=service_of(request).request_changes(chat_id, preview), **shown,
    )


@router.post("/chats/{chat_id}/manual/copied", status_code=204)
def manual_copied(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form),
                  viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    receipt = form.get("receipt", "")
    try:
        if form.get("card"):
            receipt = service_of(request).remember_card(chat_id, form["card"], form.get("digest", ""))
        else:
            service_of(request).remember_manual_request(chat_id, receipt)
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    request.app.state.manual_copies.remember(viewer.session.token_hash, chat_id, receipt)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/request")
def pick(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """«Пересобрать» в «Составе запроса» (раздел 10.1): выбор запоминается в чате, затем та же страница собирает запрос
    заново. shown — номера показанных элементов, in-N — отмеченные (номера не данные). Отправки и копирования здесь нет."""
    writable_chat(request, chat_id, viewer)
    shown = _numbers(form.get("shown", "").split(","))
    excluded = {seq for seq in shown if f"in-{seq}" not in form}
    if "initial" in form:
        shown &= excluded ^ _numbers(form["initial"].split(","))
    repo_of(request).set_excluded(chat_id, shown, excluded)
    back = "manual" if form.get("back") == "manual" else "send"
    return RedirectResponse(f"/chats/{chat_id}/{back}", status_code=303)


@router.post("/chats/{chat_id}/items/{item_id}/request")
def toggle(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """Переключатель в ленте: элемент не входит в запросы (excluded=yes) или снова входит."""
    writable_chat(request, chat_id, viewer)
    if not repo_of(request).set_item_excluded(chat_id, item_id, form.get("excluded") == "yes"):
        raise HTTPException(404, "Элемент не найден")
    mode = "" if form.get("back") == "conversation" else "/advanced"
    return RedirectResponse(f"/chats/{chat_id}{mode}#item-{item_id}", status_code=303)


@router.post("/chats/{chat_id}/send")
def send(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    writable_chat(request, chat_id, viewer)
    # Исключённое после показа (переключатель в ленте в другой вкладке) тоже не уходит: состав меняется, отпечаток
    # не совпадает — отказ «Запрос изменился после показа» вместо отправки помеченного элемента облаку.
    exclude = frozenset(_numbers(form.get("exclude", "").split(",")))
    if "shown" in form:
        shown = _numbers(form["shown"].split(","))
        if {seq for seq in shown if f"in-{seq}" not in form} != exclude:
            raise HTTPException(400, "Состав изменился. Пересоберите запрос.")
    exclude |= _exclude(request, chat_id)
    try:
        item = service_of(request).send(chat_id, viewer.user.id, form.get("digest", ""), exclude)
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    return RedirectResponse(f"/chats/{chat_id}/advanced#item-{item.id}", status_code=303)


@router.get("/chats/{chat_id}/items/{item_id}/stream")
def stream(request: Request, chat_id: str, item_id: str, viewer: Viewer = Depends(get_viewer)) -> Response:
    """События сервера (раздел 14): весь восстановленный к этому моменту текст, затем «done» — страница
    перезагружается и показывает полное восстановление. Только чтение: генерация от соединения не зависит."""
    own_chat(request, chat_id, viewer)
    item = repo_of(request).item(chat_id, item_id)
    if item is None or item.kind != "answer" or item.source != "api":
        raise HTTPException(404, "Ответ не найден")
    service = service_of(request)
    live = service.live.get(item_id)
    try:
        state, _ = repo_of(request).load_state(chat_id)
    except KeyError:
        raise HTTPException(404, "Ответ не найден") from None
    restorer = StreamRestorer(state, repo_of(request).settings())

    async def events() -> AsyncIterator[str]:
        seen = 0
        waiting = item.status == "queued"
        deadline = monotonic() + MAX_WAIT
        while True:
            if await request.is_disconnected():
                return
            if live is not None:
                if waiting:
                    status = await anyio.to_thread.run_sync(repo_of(request).item_status, chat_id, item_id)
                    waiting = status == "queued"
                    if status == "running":
                        yield "event: started\ndata: {}\n\n"
                    elif not waiting:
                        yield "event: done\ndata: {}\n\n"
                        return
                    elif not live.finished and monotonic() >= deadline:
                        # Аварийный предел для потерянного задания. Читатель не отменяет отправку.
                        yield "event: timeout\ndata: {}\n\n"
                        return
                text = live.text()
                if len(text) > seen:
                    # Восстановление всего показанного префикса — в потоке, не в цикле событий: на длинном ответе
                    # с большой таблицей оно идёт десятки миллисекунд и остановило бы страницы всех пользователей.
                    shown = await anyio.to_thread.run_sync(restorer.feed, text[seen:])
                    seen = len(text)
                    yield f"data: {json.dumps({'text': shown}, ensure_ascii=False)}\n\n"
            if live is None or live.finished:
                yield "event: done\ndata: {}\n\n"
                return
            yield ": keepalive\n\n"
            await asyncio.sleep(_TICK)

    return StreamingResponse(events(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})


@router.post("/chats/{chat_id}/items/{item_id}/stop")
def stop(request: Request, chat_id: str, item_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-8.6: генерацию можно остановить; полученная часть сохраняется неполной."""
    own_chat(request, chat_id, viewer)
    try:
        service_of(request).stop(chat_id, item_id)
    except SendRefused as exc:
        raise HTTPException(409, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Ответ уже получен или не найден") from None
    return RedirectResponse(f"/chats/{chat_id}/advanced#item-{item_id}", status_code=303)


@router.post("/chats/{chat_id}/ask-local")
def ask_local(request: Request, chat_id: str, form: dict[str, str] = Depends(get_form), viewer: Viewer = Depends(get_viewer)) -> Response:
    """FR-9.4: вопрос локальной модели вместо облачной — без очистки: оригиналы уходят только по адресу локальной модели
    (петлевой, частный или доверенный, SEC-12), не облаку."""
    writable_chat(request, chat_id, viewer)
    try:
        item = service_of(request).ask_local(chat_id, viewer.user.id, form.get("selection"),
                                             confirm_originals=form.get("confirm_originals") == "yes")
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except EditRefused as exc:
        raise HTTPException(400, str(exc)) from None
    return RedirectResponse(f"/chats/{chat_id}/advanced#item-{item.id}", status_code=303)
