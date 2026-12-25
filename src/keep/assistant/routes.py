"""The assistant's HTTP routes (REV-79, REV-84; assistant 5).

Under ``/api/tenants/{tenant_id}/assistant``. Every POST is a mutation (session,
same-origin ``Origin``, ``X-CSRF-Token``) with a ``command_id`` and a receipt scoped
``"{tenant}:{actor}:assistant-<operation>"``. Status answers whether or not the
assistant is configured; every other route answers 503 ``assistant_not_configured``
while it is off.
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, Request
from pydantic import Field, field_validator

from keep.access import ROLE_RANK, authorize
from keep.models import StrictModel, uuid_string
from keep.serialization import wire
from keep.shared.errors import AppError
from keep.shared.transactions import command_result, save_result

from keep.assistant import approval, facts, memory, store, turn, views
from keep.assistant.selection import SelectedAlertIds
from keep.live import BoundedStream

router = APIRouter(prefix="/api/tenants/{tenant_id}/assistant", tags=["assistant"])

MAX_MESSAGE = 4000
STREAM_HEADERS = {
    "Cache-Control": "private, no-store, no-transform",
    "X-Accel-Buffering": "no",
    "Content-Encoding": "identity",
}
Section = Literal[
    "alerts",
    "incidents",
    "presets",
    "dashboards",
    "rules",
    "maintenance",
    "reports",
    "admin",
    "other",
]


def _uuid(value):
    return None if value is None else uuid_string(value)


class CommandBody(StrictModel):
    command_id: str
    _command = field_validator("command_id")(uuid_string)


class RenameChatBody(CommandBody):
    title: Annotated[str, Field(max_length=1000)]

    @field_validator("title")
    @classmethod
    def named(cls, value):
        value = facts.line(value)
        if not 1 <= len(value) <= store.TITLE_LENGTH:
            raise ValueError(f"A chat name has 1 to {store.TITLE_LENGTH} characters")
        return value


class Feed(StrictModel):
    cel: Annotated[str, Field(max_length=16384)] = "true"
    q: Annotated[str, Field(max_length=256)] = ""
    include_suppressed: bool = False


class ScreenContext(StrictModel):
    section: Section
    alert_id: str | None = None
    incident_id: str | None = None
    preset_id: str | None = None
    dashboard_id: str | None = None
    rule_id: str | None = None
    window_id: str | None = None
    feed: Feed | None = None
    selected_alert_ids: SelectedAlertIds | None = None
    _ids = field_validator(
        "alert_id", "incident_id", "preset_id", "dashboard_id", "rule_id", "window_id"
    )(_uuid)


class MessageBody(CommandBody):
    text: Annotated[str, Field(min_length=1, max_length=MAX_MESSAGE)]
    context: ScreenContext
    # Try again names the message whose turn failed; this one takes its place (assistant 4).
    replaces_message_id: str | None = None
    _replaces = field_validator("replaces_message_id")(_uuid)

    @field_validator("text")
    @classmethod
    def written(cls, value):
        if not value.strip():
            raise ValueError("A message needs text")
        return value


class Edit(StrictModel):
    index: Annotated[int, Field(ge=0, lt=100)]
    text: Annotated[str, Field(min_length=1, max_length=10000)] | None = None
    severity: Annotated[str, Field(min_length=1, max_length=32)] | None = None


class ApproveBody(CommandBody):
    edits: Annotated[list[Edit], Field(max_length=100)] | None = None
    # Answered with their current revisions, like the card's own alerts; not part of the
    # command (assistant 5).
    selected_alert_ids: SelectedAlertIds | None = None


def enabled(request):
    assistant = getattr(request.app.state, "assistant", None)
    if assistant is None:
        raise AppError("assistant_not_configured", "The assistant isn't set up in this Keep.", 503)
    return assistant


@router.get("/status")
def status(tenant_id: str, request: Request):
    assistant = getattr(request.app.state, "assistant", None)
    with request.app.state.db.transaction() as conn:
        _, _, role = authorize(conn, request, tenant_id)
    return {
        "data": {
            "enabled": assistant is not None,
            "provider": assistant.provider if assistant is not None else None,
            "can_change": ROLE_RANK[role] >= ROLE_RANK["edit"],
        },
        "meta": {},
    }


@router.get("/chats")
def list_chats(tenant_id: str, request: Request):
    enabled(request)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id)
        rows = store.chats(conn, tenant_id, actor["id"])
    return {"data": [views.listed_chat(row) for row in rows], "meta": {}}


@router.post("/chats", status_code=201)
def create_chat(tenant_id: str, body: CommandBody, request: Request):
    enabled(request)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id, mutation=True)
        key = f"{tenant_id}:{actor['id']}:assistant-chat-create"
        stored, fingerprint = command_result(conn, key, body.command_id, body.model_dump())
        if stored is not None:
            return stored
        row = store.create_chat(conn, tenant_id, actor["id"])
        return save_result(
            conn, key, body.command_id, fingerprint, {"data": views.chat(row), "meta": {}}, 201
        )


@router.get("/chats/{chat_id}")
def read_chat(tenant_id: str, chat_id: str, request: Request):
    enabled(request)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id)
        row = store.chat(conn, tenant_id, actor["id"], chat_id)
        now = store.now(conn)
        messages = store.messages(conn, tenant_id, chat_id)
        proposals = store.proposals(conn, tenant_id, chat_id)
        return {
            "data": {
                **views.chat(row),
                "messages": [views.message(message) for message in messages],
                "proposals": [views.proposal(proposal, now) for proposal in proposals],
            },
            "meta": {},
        }


# The user names and deletes their own chats (REV-84, assistant 9). Receipts hold the ID
# and the outcome only, never the name.


def _chat_command(request, tenant, chat_id, operation, outcome, body, run):
    enabled(request)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant, mutation=True)
        key = f"{tenant}:{actor['id']}:assistant-chat-{operation}"
        payload = {"target": chat_id, **body.model_dump()}
        stored, fingerprint = command_result(conn, key, body.command_id, payload)
        if stored is not None:
            return stored
        run(conn, actor["id"])
        data = {"id": chat_id, "state": outcome}
        return save_result(conn, key, body.command_id, fingerprint, {"data": data, "meta": {}})


@router.post("/chats/{chat_id}/rename")
def rename_chat(tenant_id: str, chat_id: str, body: RenameChatBody, request: Request):
    def run(conn, principal):
        store.rename_chat(conn, tenant_id, principal, chat_id, body.title)

    return _chat_command(request, tenant_id, chat_id, "rename", "renamed", body, run)


@router.post("/chats/{chat_id}/delete")
def delete_chat(tenant_id: str, chat_id: str, body: CommandBody, request: Request):
    def run(conn, principal):
        store.delete_chat(conn, tenant_id, principal, chat_id)

    return _chat_command(request, tenant_id, chat_id, "delete", "deleted", body, run)


def _stream(events, on_close=None):
    return BoundedStream(
        events,
        on_close=on_close,
        media_type="text/event-stream",
        headers=STREAM_HEADERS,
    )


@router.post("/chats/{chat_id}/messages")
async def post_message(tenant_id: str, chat_id: str, body: MessageBody, request: Request):
    assistant = enabled(request)
    actor, replayed = await asyncio.to_thread(turn.lookup, request, tenant_id, chat_id, body)
    if replayed is not None:
        return _stream(turn.replay(replayed))
    admission = await assistant.admit(actor["id"])
    try:
        started = await asyncio.to_thread(turn.begin, request, tenant_id, chat_id, body)
    except BaseException:
        admission.release()
        raise
    if isinstance(started, list):  # an identical retry stored it meanwhile
        admission.release()
        return _stream(turn.replay(started))
    running = turn.TurnStream(request, started, assistant, admission)
    return _stream(running.events(), on_close=running.close)


@router.post("/proposals/{proposal_id}/approve")
def approve(tenant_id: str, proposal_id: str, body: ApproveBody, request: Request):
    enabled(request)
    return approval.approve(request, tenant_id, proposal_id, body)


@router.post("/proposals/{proposal_id}/cancel")
def cancel(tenant_id: str, proposal_id: str, body: CommandBody, request: Request):
    enabled(request)
    return approval.cancel(request, tenant_id, proposal_id, body)


@router.post("/proposals/{proposal_id}/prepare-again")
def prepare_again(tenant_id: str, proposal_id: str, body: CommandBody, request: Request):
    enabled(request)
    return approval.prepare_again(request, tenant_id, proposal_id, body)


@router.post("/proposals/{proposal_id}/undo")
def undo(tenant_id: str, proposal_id: str, body: CommandBody, request: Request):
    enabled(request)
    return approval.undo(request, tenant_id, proposal_id, body)


# What the assistant knows about the caller (REV-82, assistant 13). Receipts hold IDs
# and the outcome only, never a word or a value.


class UndoMemoryBody(CommandBody):
    message_id: str
    change_id: str
    _ids = field_validator("message_id", "change_id")(uuid_string)


def _memory_command(request, tenant, operation, body, run, *, target=None):
    """Run one memory command: ``run(conn, principal)`` returns its answer and, for the
    log, the area it changed (None for all of them)."""
    enabled(request)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant, mutation=True)
        key = f"{tenant}:{actor['id']}:assistant-memory-{operation}"
        payload = {"target": target, **body.model_dump()}
        stored, fingerprint = command_result(conn, key, body.command_id, payload)
        if stored is not None:
            return stored
        data, outcome, area = run(conn, str(actor["id"]))
        answer = save_result(conn, key, body.command_id, fingerprint, {"data": data, "meta": {}})
    memory.record([(outcome, area)])
    return answer


@router.get("/memory")
def read_memory(tenant_id: str, request: Request):
    enabled(request)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id)
        rows = memory.rows(conn, tenant_id, actor["id"])
    return {"data": {"items": wire([memory.view(row) for row in rows])}, "meta": {}}


@router.post("/memory/clear")
def clear_memory(tenant_id: str, body: CommandBody, request: Request):
    def run(conn, principal):
        memory.clear(conn, tenant_id, principal)
        return {"state": "cleared"}, "cleared", None

    return _memory_command(request, tenant_id, "clear", body, run)


@router.post("/memory/undo")
def undo_memory(tenant_id: str, body: UndoMemoryBody, request: Request):
    def run(conn, principal):
        area = memory.undo(conn, tenant_id, principal, body.message_id, body.change_id)
        data = {"message_id": body.message_id, "change_id": body.change_id, "state": "undone"}
        return data, "undone", area

    return _memory_command(request, tenant_id, "undo", body, run)


@router.post("/memory/{item_id}/forget")
def forget_memory(tenant_id: str, item_id: str, body: CommandBody, request: Request):
    def run(conn, principal):
        row = memory.forget_item(conn, tenant_id, principal, item_id)
        return {"id": item_id, "state": "forgotten"}, "forgotten", row["area"]

    return _memory_command(request, tenant_id, "forget", body, run, target=item_id)
