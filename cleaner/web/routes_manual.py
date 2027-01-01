"""Studio's manual-text workspace, with no completion or provider route."""
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import Field

from cleaner.native import rust
from cleaner.service import InputView
from cleaner.web import render
from cleaner.web.deps import bearer_token, display_chat, get_api_caller, repo_of, service_of
from cleaner.web.i18n import identity
from cleaner.web.routes_api import RuleIn, StudioBody, edit_rule

router = APIRouter(prefix="/api/v1/manual")
_ID = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


@dataclass(frozen=True)
class ManualCaller:
    user_id: str
    studio: bool = False


def _personal(request: Request) -> ManualCaller:
    return ManualCaller(*rust.manual_access(request, bearer_token(request), get_api_caller))


def _owner(request: Request, chat_id: str, caller: ManualCaller = Depends(_personal)) -> ManualCaller:
    rust.manual_owner(repo_of(request), chat_id, caller.user_id, False)
    return caller


@router.get("/access")
def access(caller: ManualCaller = Depends(_personal)) -> dict:
    return {"owner": caller.user_id}


@router.get("/history")
def history(request: Request, caller: ManualCaller = Depends(_personal)) -> dict:
    return rust.manual_chats(request, caller.user_id, True, display_chat)


@router.get("/history/{chat_id}")
def history_view(request: Request, chat_id: str, caller: ManualCaller = Depends(_personal)) -> dict:
    return rust.manual_dialogue(request, chat_id, caller.user_id, render, identity, display_chat)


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
    rust.create_manual_chat(request.app.state, body, caller)
    return Response(status_code=204)


@router.get("/chats")
def chats(request: Request, caller: ManualCaller = Depends(_personal)) -> dict:
    return rust.manual_chats(request, caller.user_id, False, display_chat)


@router.delete("/chats/{chat_id}", status_code=204)
def delete_chat(request: Request, chat_id: str, caller: ManualCaller = Depends(_owner)) -> Response:
    service_of(request).delete_chat(chat_id, caller.user_id, via="api")
    return Response(status_code=204)


@router.get("/chats/{chat_id}")
def view(request: Request, chat_id: str, caller: ManualCaller = Depends(_owner)) -> dict:
    return rust.manual_dialogue(request, chat_id, None, render, identity, display_chat)


def _input_output(entry: InputView, state) -> dict:
    return rust.manual_input(entry, state.entities, render.TYPE_NAMES, identity)


def _answer_output(item, entry=None) -> dict:
    return rust.manual_answer(item, render.SEGMENT_NAMES, entry.result if entry else None)


@router.post("/chats/{chat_id}/items/{item_id}/reviewed", status_code=204)
def reviewed(request: Request, chat_id: str, item_id: str, body: ConfirmCopy,
             caller: ManualCaller = Depends(_owner)) -> Response:
    rust.manual_item(service_of(request), chat_id, caller.user_id, item_id, body, False)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/texts", status_code=202)
def add_text(request: Request, chat_id: str, body: Prompt, caller: ManualCaller = Depends(_owner)) -> dict:
    return rust.manual_prompt(request.app.state, chat_id, caller.user_id, body)


@router.patch("/chats/{chat_id}/items/{item_id}", status_code=204)
def edit_text(request: Request, chat_id: str, item_id: str, body: EditText,
              caller: ManualCaller = Depends(_owner)) -> Response:
    rust.manual_item(service_of(request), chat_id, caller.user_id, item_id, body, True)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/rules")
def rule(request: Request, chat_id: str, body: RuleIn, caller: ManualCaller = Depends(_owner)) -> dict:
    return edit_rule(request, chat_id, caller.user_id, body)


@router.post("/chats/{chat_id}/refresh", status_code=204)
def refresh(request: Request, chat_id: str, item_id: str | None = None, caller: ManualCaller = Depends(_owner)) -> Response:
    rust.manual_refresh(request.app.state, chat_id, caller.user_id, item_id)
    return Response(status_code=204)


@router.post("/chats/{chat_id}/copy")
def copy(request: Request, chat_id: str, body: ConfirmCopy, caller: ManualCaller = Depends(_owner)) -> dict:
    return rust.manual_copy(request.app.state, chat_id, body.digest, render)


@router.post("/chats/{chat_id}/items/{item_id}/copy")
def copy_item(request: Request, chat_id: str, item_id: str, body: CopyItem,
              caller: ManualCaller = Depends(_owner)) -> dict:
    return rust.manual_copy_item(request.app.state, chat_id, item_id, body, render)


@router.post("/chats/{chat_id}/restore")
def restore(request: Request, chat_id: str, body: Restore, caller: ManualCaller = Depends(_owner)) -> dict:
    return rust.manual_restore(service_of(request), chat_id, caller.user_id, body, render.SEGMENT_NAMES)


@router.delete("/chats/{chat_id}/transfer/{transfer}", status_code=204)
def cancel(request: Request, chat_id: str, transfer: str, caller: ManualCaller = Depends(_owner)) -> Response:
    repo_of(request).consume_manual_transfer(chat_id, transfer)
    return Response(status_code=204)
