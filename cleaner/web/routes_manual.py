"""Studio's manual-text workspace, with no completion or provider route."""
import hashlib
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import Field

from cleaner.core.restore import Segment
from cleaner.egress import studio_oidc
from cleaner.native import rust
from cleaner.service import STUDIO_MANUAL, EditRefused, InputView, SendRefused, TextTooLong, last_included
from cleaner.storage.db import transaction
from cleaner.web import render
from cleaner.web.deps import bearer_token, display_chat, get_api_caller, repo_of, service_of
from cleaner.web.i18n import identity
from cleaner.web.routes_api import RuleIn, StudioBody, edit_rule, extraction_fields, replacements
from cleaner.web.routes_chats import list_state, shown_digest

router = APIRouter(prefix="/api/v1/manual")
_CHANGE = "Запрос изменился: проверьте его ещё раз"
_PENDING = "Сначала восстановите ответ или отмените перенос"
_ID = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


@dataclass(frozen=True)
class ManualCaller:
    user_id: str
    studio: bool = False


def _personal(request: Request) -> ManualCaller:
    token = bearer_token(request)
    if token.startswith(studio_oidc.MANUAL_PREFIX):
        provider = request.app.state.studio_oidc
        if provider is None:
            raise HTTPException(403, "Вход через Studio в Cleaner не настроен")
        try:
            subject, login = provider.manual_identity(token)
        except studio_oidc.Refused:
            raise HTTPException(401, "Studio не подтвердила доступ к ручной очистке") from None
        except studio_oidc.Unavailable:
            raise HTTPException(503, "Studio пока недоступна для проверки доступа") from None
        user_id = repo_of(request).studio_user(provider.issuer, subject,
                                               login if studio_oidc.PROFILE_LOGIN.fullmatch(login) else "")
        if user_id is None:
            raise HTTPException(403, "Доступ к Cleaner для этой учётной записи Studio отключён")
        return ManualCaller(user_id, studio=True)
    caller = get_api_caller(request)
    if caller.key.upstream and not caller.key.upstream.startswith("provider:"):
        raise HTTPException(403, "Для ручной очистки выберите ключ Cleaner «Личный API» или «Агент через подключение». "
                                 "Ключи подписок, Studio client и изолированной очистки не подходят.")
    return ManualCaller(caller.user.id)


def _owner(request: Request, chat_id: str, caller: ManualCaller = Depends(_personal)) -> ManualCaller:
    chat = repo_of(request).chat(chat_id)
    if chat is None or chat.kind not in (STUDIO_MANUAL, "chat") or chat.user_id != caller.user_id:
        raise HTTPException(404, "Чат не найден")
    return caller


@router.get("/access")
def access(caller: ManualCaller = Depends(_personal)) -> dict:
    return {"owner": caller.user_id}


@router.get("/history")
def history(request: Request, caller: ManualCaller = Depends(_personal)) -> dict:
    chats = repo_of(request).chats(caller.user_id, only_kind="chat")
    return {"items": [{"id": chat.id, "title": display_chat(request, chat).title} for chat in chats]}


@router.get("/history/{chat_id}")
def history_view(request: Request, chat_id: str, caller: ManualCaller = Depends(_personal)) -> dict:
    repo = repo_of(request)
    with repo.lock:
        chat = repo.chat(chat_id)
        if chat is None or chat.kind != "chat" or chat.user_id != caller.user_id:
            raise HTTPException(404, "Чат не найден")
    try:
        with service_of(request).current_view(chat_id) as dialogue:
            entries = []
            for entry in dialogue.items:
                if isinstance(entry, InputView):
                    entries.append(_input_output(entry, dialogue.state))
                    continue
                entries.append(_answer_output(entry.item, entry))
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    return {"title": display_chat(request, chat).title, "items": entries}


class NewChat(StudioBody):
    id: _ID
    cleanup_digest: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")
    title: str | None = Field(None, max_length=200)


class Prompt(StudioBody):
    text: str
    previous: _ID | None
    transfer: _ID | None = None


class ConfirmCopy(StudioBody):
    digest: _Digest


class CopyItem(ConfirmCopy):
    transfer: _ID | None = None


class EditText(ConfirmCopy):
    text: str


class Restore(StudioBody):
    text: str
    transfer: _ID | None = None


@router.put("/chats", status_code=204)
def create(request: Request, body: NewChat, caller: ManualCaller = Depends(_personal)) -> Response:
    legacy = body.title is None
    if (legacy and caller.studio != (body.cleanup_digest is not None)) or (not legacy and body.cleanup_digest is not None):
        raise HTTPException(422, "Неверные параметры удаления ручного диалога")
    repo = repo_of(request)
    kind = STUDIO_MANUAL if legacy else "chat"
    now = request.app.state.clock.now().astimezone(request.app.state.tz)
    title = "Studio" if legacy else body.title.strip() or f"Чат от {now:%d.%m.%Y %H:%M}"
    with repo.lock, transaction(repo.conn):
        chat = repo.chat(body.id)
        if chat is None:
            repo.create_chat(caller.user_id, title, kind=kind, chat_id=body.id)
            if body.cleanup_digest is not None:
                repo.save_studio_manual_cleanup(body.id, body.cleanup_digest)
        elif (chat.kind != kind or chat.user_id != caller.user_id
              or (legacy and caller.studio and repo.studio_manual_cleanup(body.id) != body.cleanup_digest)):
            raise HTTPException(404, "Чат не найден")
    if chat is None:
        repo.audit("chat_created", caller.user_id, body.id, via="api")
    return Response(status_code=204)


@router.get("/chats")
def chats(request: Request, caller: ManualCaller = Depends(_personal)) -> dict:
    repo = repo_of(request)
    states = repo.item_states(caller.user_id)
    chats = repo.chats(caller.user_id, only_kind=("chat", STUDIO_MANUAL))
    return {"items": [{"id": chat.id, "title": display_chat(request, chat).title, "updated_at": chat.updated_at,
                       "state": list_state(states.get(chat.id, []))} for chat in chats]}


@router.delete("/chats/{chat_id}", status_code=204)
def delete_chat(request: Request, chat_id: str, caller: ManualCaller = Depends(_owner)) -> Response:
    service_of(request).delete_chat(chat_id, caller.user_id, via="api")
    return Response(status_code=204)


def _preview(request: Request, chat_id: str, items) -> dict:
    last = last_included(items)
    if last is None or last.kind == "answer" or last.status != "done":
        return {}
    repo = repo_of(request)
    service = service_of(request)
    try:
        preview = service.manual(chat_id, repo.excluded_seqs(chat_id))
    except (EditRefused, SendRefused) as exc:
        return {"error": str(exc)}
    outgoing = preview.outgoing
    if outgoing is None:
        return {"error": preview.refused}
    result = {"stale": preview.stale, "leaks": len(outgoing.leaks), "blocked": outgoing.blocked}
    if not preview.manual_receipt:
        return result
    context = outgoing.context
    version = repo.chat_version(chat_id)
    if rust is not None:
        return result | rust.manual_preview(context, version, render.ROLE_NAMES) | {"receipt": preview.manual_receipt}
    result["digest"] = hashlib.sha256(f"{version}:{context.digest()}".encode()).hexdigest()
    result["body"] = "\n\n".join(
        render.dialogue_heading(role) + content
        for role, content in ((m.role, m.text) for m in context.messages)
    )
    result["text"] = render.dialogue_heading("system") + context.system + "\n\n" + result["body"]
    return result | {"receipt": preview.manual_receipt}


@router.get("/chats/{chat_id}")
def view(request: Request, chat_id: str, caller: ManualCaller = Depends(_owner)) -> dict:
    repo = repo_of(request)
    try:
        with service_of(request).current_view(chat_id) as dialogue:
            transfer = repo.manual_transfer(chat_id)
            preview = _preview(request, chat_id, [entry.item for entry in dialogue.items])
            preview.pop("receipt", None)
            digest = preview.get("digest")
            if transfer is not None and (not digest or transfer["digest"] != repo.manual_digest(chat_id, digest)):
                preview.pop("text", None)
                preview.pop("body", None)
                preview.pop("digest", None)
            entries = [_input_output(entry, dialogue.state) if isinstance(entry, InputView) else _answer_output(entry.item, entry)
                       for entry in dialogue.items]
            chat = display_chat(request, repo.chat(chat_id))
            return {"title": chat.title, "items": entries, "preview": preview,
                    "transfer": transfer["id"] if transfer else None}
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None


def _input_output(entry: InputView, state) -> dict:
    if rust is not None:
        return rust.manual_input(entry, state.entities, render.TYPE_NAMES, identity)
    item = entry.item
    result = {"id": item.id, "role": "system" if item.source == "instruction" else "user",
              "source": item.source, **extraction_fields(item), "text": item.original, "status": item.status,
              "replacements": replacements(item, state), "error": item.meta.get("error", ""),
              "readiness": entry.readiness}
    if item.status in ("done", "failed"):
        result["edit_digest"] = hashlib.sha256(item.original.encode()).hexdigest()
    if entry.deliverable:
        result["sanitized"] = item.sanitized
        result["review_digest"] = shown_digest(item)
        result["marks"] = [{"start": start, "end": end, "title": props["title"]}
                           for start, end, props in render.sanitized_marks(item, state, [])]
    elif item.status == "done":
        result["blocked"] = True
    return result


def _answer_output(item, entry=None) -> dict:
    if rust is not None:
        return rust.manual_answer(item, render.SEGMENT_NAMES, entry.result if entry else None)
    result = {"id": item.id, "role": "assistant", "text": entry.result.text if entry else item.sanitized,
              "status": item.status,
              "unknown": item.meta.get("unknown", entry.result.counters.get("unknown", 0) if entry else 0),
              "error": item.meta.get("error", "")}
    if item.source != "local":
        result["raw"] = item.original
        if "received_counts" in item.meta:
            result["received_counts"] = item.meta["received_counts"]
        if item.meta.get("restored_edited"):
            result["edited"] = True
    if item.status in ("done", "partial"):
        result["edit_digest"] = hashlib.sha256(result["text"].encode()).hexdigest()
        segments = entry.result.segments if entry else [Segment(**mark) for mark in item.meta.get("restored_segments", ())]
        result["marks"] = _answer_marks(segments)
        if "raw" in result:
            raw_segments = entry.result.raw_segments if entry else [Segment(**mark) for mark in item.meta.get("raw_segments", ())]
            result["raw_marks"] = _answer_marks(raw_segments)
    return result


def _answer_marks(segments: list[Segment]) -> list[dict]:
    return [{"start": mark.start, "end": mark.end, "type": mark.type, "kind": mark.kind,
             "title": render.SEGMENT_NAMES.get(mark.kind, mark.kind)} for mark in segments]


@router.post("/chats/{chat_id}/items/{item_id}/reviewed", status_code=204)
def reviewed(request: Request, chat_id: str, item_id: str, body: ConfirmCopy,
             caller: ManualCaller = Depends(_owner)) -> Response:
    try:
        service_of(request).mark_reviewed(chat_id, caller.user_id, item_id, body.digest)
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    return Response(status_code=204)


@router.post("/chats/{chat_id}/texts", status_code=202)
def add_text(request: Request, chat_id: str, body: Prompt, caller: ManualCaller = Depends(_owner)) -> dict:
    if not body.text.strip():
        raise HTTPException(422, "Пустой текст")
    repo = repo_of(request)
    with repo.lock:
        try:
            items = repo.items(chat_id)
            active = repo.manual_transfer(chat_id)
            if (active["id"] if active is not None else None) != body.transfer:
                raise HTTPException(409, _PENDING)
            last = items[-1] if items else None
            if (last.id if last else None) != body.previous:
                raise HTTPException(409, _CHANGE)
            service = service_of(request)
            if sum(len(item.original) for item in items) + len(body.text) > service.max_text_chars:
                raise HTTPException(413, "Достигнут предел длины диалога: начните новый")

            def consume() -> None:
                if body.transfer is not None and not repo.consume_manual_transfer(chat_id, body.transfer):
                    raise EditRefused(_CHANGE)

            item = service.add_input(chat_id, caller.user_id, body.text, "program",
                                     validate=consume if active is not None else None)
        except EditRefused as exc:
            raise HTTPException(409, str(exc)) from None
        except TextTooLong as exc:
            raise HTTPException(413, str(exc)) from None
        except KeyError:
            raise HTTPException(404, "Чат не найден") from None
    return {"item_id": item.id}


@router.patch("/chats/{chat_id}/items/{item_id}", status_code=204)
def edit_text(request: Request, chat_id: str, item_id: str, body: EditText,
              caller: ManualCaller = Depends(_owner)) -> Response:
    if not body.text.strip():
        raise HTTPException(422, "Пустой текст")
    try:
        service_of(request).replace_manual_text(chat_id, caller.user_id, item_id, body.text, body.digest, limit_chat=True)
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    return Response(status_code=204)


@router.post("/chats/{chat_id}/rules")
def rule(request: Request, chat_id: str, body: RuleIn, caller: ManualCaller = Depends(_owner)) -> dict:
    return edit_rule(request, chat_id, caller.user_id, body)


@router.post("/chats/{chat_id}/refresh", status_code=204)
def refresh(request: Request, chat_id: str, item_id: str | None = None, caller: ManualCaller = Depends(_owner)) -> Response:
    repo = repo_of(request)
    service = service_of(request)
    try:
        if item_id is not None:
            service.retry(chat_id, caller.user_id, item_id)
            return Response(status_code=204)
        failed = [i for i in repo.items(chat_id) if i.kind == "input" and i.status == "failed"]
        if failed:
            if any(not item.original for item in failed):
                raise EditRefused("Файл не был извлечён. Загрузите его ещё раз.")
            for item in failed:
                service.retry(chat_id, caller.user_id, item.id)
        else:
            service.refresh(chat_id, caller.user_id)
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    return Response(status_code=204)


@router.post("/chats/{chat_id}/copy")
def copy(request: Request, chat_id: str, body: ConfirmCopy, caller: ManualCaller = Depends(_owner)) -> dict:
    repo = repo_of(request)
    with repo.lock:
        try:
            preview = _preview(request, chat_id, repo.items(chat_id))
            if preview.get("digest") != body.digest:
                raise HTTPException(409, _CHANGE)
            transfer = _start_transfer(request, chat_id, preview)
        except KeyError:
            raise HTTPException(404, "Чат не найден") from None
    return {"transfer": transfer, "text": preview["text"]}


def _start_transfer(request: Request, chat_id: str, preview: dict, previous: str | None = None) -> str:
    repo = repo_of(request)
    active = repo.manual_transfer(chat_id)
    if active is not None:
        if active["digest"] == repo.manual_digest(chat_id, preview["digest"]):
            return active["id"]
        if active["id"] != previous:
            raise HTTPException(409, _PENDING)
    transfer = uuid.uuid4().hex
    service = service_of(request)
    _, count = service.manual_snapshot(chat_id, preview["receipt"])
    state, _ = repo.load_state(chat_id)
    with transaction(repo.conn):
        if active is not None:
            repo.consume_manual_transfer(chat_id, active["id"])
        repo.save_manual_transfer(chat_id, transfer, preview["digest"], count, state)
        service.remember_manual_request(chat_id, preview["receipt"])
    return transfer


@router.post("/chats/{chat_id}/items/{item_id}/copy")
def copy_item(request: Request, chat_id: str, item_id: str, body: CopyItem,
              caller: ManualCaller = Depends(_owner)) -> dict:
    repo = repo_of(request)
    try:
        with service_of(request).current_view(chat_id, item_id) as current:
            items = repo.items(chat_id)
            entries = current.items
            if not entries or not isinstance(entries[0], InputView):
                raise KeyError(item_id)
            entry, = entries
            if not entry.deliverable or shown_digest(entry.item) != body.digest:
                raise HTTPException(409, _CHANGE)
            transfer = None
            if (last := last_included(items)) and last.id == item_id:
                preview = _preview(request, chat_id, items)
                if not preview.get("digest"):
                    raise HTTPException(409, _CHANGE)
                transfer = _start_transfer(request, chat_id, preview, body.transfer)
            return {"transfer": transfer, "text": entry.item.sanitized}
    except KeyError:
        raise HTTPException(404, "Текст не найден") from None
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None


@router.post("/chats/{chat_id}/restore")
def restore(request: Request, chat_id: str, body: Restore, caller: ManualCaller = Depends(_owner)) -> dict:
    if not body.text.strip():
        raise HTTPException(422, "Пустой текст")
    try:
        item = service_of(request).restore_transfer(chat_id, caller.user_id, body.transfer, body.text)
    except TextTooLong as exc:
        raise HTTPException(413, str(exc)) from None
    except EditRefused as exc:
        raise HTTPException(409, str(exc)) from None
    except KeyError:
        raise HTTPException(404, "Чат не найден") from None
    return _answer_output(item)


@router.delete("/chats/{chat_id}/transfer/{transfer}", status_code=204)
def cancel(request: Request, chat_id: str, transfer: str, caller: ManualCaller = Depends(_owner)) -> Response:
    repo_of(request).consume_manual_transfer(chat_id, transfer)
    return Response(status_code=204)
