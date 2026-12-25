"""One assistant turn: a user message and the reply, streamed (REV-79, assistant 4 and 5).

The turn runs inside the user's request; nothing continues after it (worker scope 3).
Its budget is 90 seconds, at most 12 tool calls and 60 seconds per model call. No
database transaction is held across a model call: each unit runs in a worker thread
under its own 10-second budget, as the live events stream does. If the client goes
away the turn is cancelled and whatever finished is kept.

The stream sends ``turn`` (the stored user message), ``step`` events as tools run,
then ``message`` (the stored reply), ``proposal`` when the reply prepared a change,
``error`` when the turn failed, and ``done``; ``: ping`` every 15 seconds. ``chat`` comes
once the assistant has named a new chat, at any point before ``done``. A message retried
with the same ``command_id`` replays the stored turn as the same events, without ``chat``
and without calling the model. Try again on a failed turn is a new message that names the
failed one: it takes its place in the chat.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import json
import logging
import math
from time import monotonic

import anyio
from pydantic import ValidationError

from keep.access import authorize
from keep.cel import CELUnavailableError, CELValidationError
from keep.observability import log_event
from keep.request_budget import request_budget
from keep.shared.errors import AppError
from keep.shared.transactions import command_result, save_result

from keep.assistant import blocks, chat_name, memory, prompt, selection, store, views
from keep.assistant.providers import MODEL_CALL_SECONDS, ModelUnavailable
from keep.assistant.runtime import MODEL_SECONDS, TOOL_CALLS, TURNS, running
from keep.assistant.tools import (
    MEMORY_TOOLS,
    ToolRefused,
    available,
    error_text,
    registry_names,
    result_text,
)

log = logging.getLogger("keep.assistant")

TURN_SECONDS = 90
MAX_TOOL_CALLS = 12
HISTORY = 20
PING_SECONDS = 15
DB_SECONDS = 10
EVENT_LIMIT = 60 * 1024
# The turn's record of its tool calls, kept with the user message (REV-82, assistant 4).
RECORD_LIMIT = 8 * 1024
# A turn still marked running after this long was cut off (the process ended).
STALE_SECONDS = TURN_SECONDS + 30
# How the model sees a proposal Keep cancelled (REV-81; prompt rules), by reason.
CANCELLED_BY_MESSAGE = "cancelled when the user wrote again"
CANCELLED_LABELS = {
    "message": CANCELLED_BY_MESSAGE,
    "newer_change": "replaced by a newer change",
}
ERRORS = {
    "assistant_model_unavailable": "The assistant can't reach its model right now.",
    "assistant_timeout": "The assistant took too long to answer.",
    "assistant_tool_limit": "The assistant needed too many steps for one message.",
    "assistant_failed": "The assistant couldn't finish this answer.",
}
END = object()
PING = ": ping\n\n"


class TurnFailed(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def event(name, data):
    return f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'), default=str)}\n\n"


def proposal_event(view, replaced=()):
    """The turn's proposal and the IDs of the waiting proposals it replaced (REV-81).
    Over the frame bound the client reads the chat; the IDs still go along when they fit,
    so an answer that arrives later can't show a replaced card as waiting again."""
    ids = {"cancelled_proposal_ids": list(replaced)} if replaced else {}
    text = event("proposal", {"proposal": view, **ids})
    if len(text.encode()) <= EVENT_LIMIT:
        return text
    text = event("proposal", {"proposal_id": view["id"], "truncated": True, **ids})
    if len(text.encode()) <= EVENT_LIMIT:
        return text
    return event("proposal", {"proposal_id": view["id"], "truncated": True})


def turn_event(user):
    """The stored user message, the IDs of the messages it replaced (Try again) and those
    of the waiting proposals it cancelled (REV-81). IDs only: a cancelled card can be
    large, and the event has no fallback."""
    data: dict[str, object] = {"user_message": views.message(user)}
    state = user["body"].get("turn") or {}
    if state.get("replaced_message_ids"):
        data["replaced_message_ids"] = state["replaced_message_ids"]
    cancelled = state.get("cancelled_proposal_ids")
    if cancelled:
        text = event("turn", {**data, "cancelled_proposal_ids": cancelled})
        if len(text.encode()) <= EVENT_LIMIT:
            return text
        # Hundreds of cards waited (Prepare again pressed again and again): the IDs
        # don't fit the stream's frame, so the client reads the chat instead.
        data["cancelled_proposals_truncated"] = True
    return event("turn", data)


def error_event(code):
    return event("error", {"code": code, "message": ERRORS[code]})


def scope(tenant, actor):
    return f"{tenant}:{actor['id']}:assistant-message"


def fingerprint(chat_id, body):
    payload = {"target": chat_id, **body.model_dump()}
    if not payload["context"]["selected_alert_ids"]:
        # As before REV-80, so a retry that crosses its deployment still replays.
        del payload["context"]["selected_alert_ids"]
    if payload["replaces_message_id"] is None:
        del payload["replaces_message_id"]  # as before Try again named what it replaces
    return payload


@dataclass
class Turn:
    request: object
    tenant_id: str
    chat_id: str
    actor: dict
    role: str
    tenant: dict
    command_id: str
    user_message: dict
    screen: dict
    history: list
    known: set
    shown: list = field(default_factory=list)  # what earlier replies of the chat showed
    offered: dict = field(default_factory=dict)  # the messages they offered as buttons
    steps: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    new_refs: set = field(default_factory=set)
    proposal: dict | None = None
    tool_calls: int = 0
    model_seconds: float = 0.0
    memory: memory.Known = field(default_factory=memory.Known)
    record: list = field(default_factory=list)  # one entry per tool call
    # What the chat is called after its first message, until the assistant names it.
    given_name: str | None = None

    @property
    def actor_id(self):
        return str(self.actor["id"])


# Units of work (worker threads) ----------------------------------------------------


def _stale(turn_state, now):
    started = turn_state.get("started_at")
    if not started:
        return True
    return now - datetime.fromisoformat(started) > timedelta(seconds=STALE_SECONDS)


def replay_events(conn, tenant, principal, chat_id, stored):
    """The stored turn as stream events, or raise 409 while it still runs."""
    now = store.now(conn)
    user = store.message(conn, tenant, chat_id, stored["data"]["message_id"])
    if user is None:
        raise AppError(*store.CHAT_NOT_FOUND)
    state = user["body"].get("turn") or {}
    if state.get("state") == "running" and not _stale(state, now):
        raise running()
    events = [turn_event(user)]
    reply = (
        store.message(conn, tenant, chat_id, state["assistant_message_id"])
        if state.get("assistant_message_id")
        else None
    )
    if reply is not None:
        for step in reply["body"].get("steps", []):
            events.append(event("step", {**step, "state": "running"}))
            events.append(event("step", step))
        events.append(event("message", {"message": views.message(reply)}))
    if state.get("proposal_id"):
        row = store.proposal(conn, tenant, principal, state["proposal_id"])
        replaced = state.get("replaced_proposal_ids") or ()
        events.append(proposal_event(views.proposal(row, now), replaced))
    code = state.get("error") or ("assistant_failed" if state.get("state") == "running" else None)
    if code:
        events.append(error_event(code))
    events.append(event("done", {}))
    return events


def lookup(request, tenant, chat_id, body):
    """Authorize and check the chat; (actor, replayed events or None)."""
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant, mutation=True)
        store.chat(conn, tenant, actor["id"], chat_id)
        stored, _ = command_result(
            conn, scope(tenant, actor), body.command_id, fingerprint(chat_id, body)
        )
        if stored is not None:
            return actor, replay_events(conn, tenant, actor["id"], chat_id, stored)
        return actor, None


def _known(conn, tenant, chat_id):
    rows = conn.execute(
        "SELECT body->'refs' AS refs FROM assistant_messages WHERE tenant_id=%s AND chat_id=%s"
        " AND role='assistant'",
        (tenant, chat_id),
    ).fetchall()
    return {tuple(ref) for row in rows for ref in (row["refs"] or ())}


def _history(conn, tenant, chat_id, rows=None):
    rows = store.messages(conn, tenant, chat_id, last=HISTORY) if rows is None else rows
    proposals = {str(row["message_id"]): row for row in store.proposals(conn, tenant, chat_id)}
    now = store.now(conn)
    result = []
    for row in rows:
        body = row["body"]
        if row["role"] == "user":
            result.append({"role": "user", "text": body.get("text", "")})
            continue
        text = body.get("model_text") or blocks.plain(body.get("blocks"))
        text = "\n\n".join([part for part in (text, *memory.history_lines(body)) if part])
        proposal = proposals.get(str(row["id"]))
        if proposal is not None:
            state = views.state_of(proposal, now)
            reason = views.cancelled_by(proposal["items"])
            if reason:
                state = CANCELLED_LABELS[reason]
            text += f"\n\n[Prepared change: {proposal['title']} ({state})]"
        if text.strip():
            result.append({"role": "assistant", "text": text.strip()})
    # The conversation starts with a user message (Anthropic requires it): replies whose
    # question fell outside the window are left out. History holds no tool calls.
    first = next((i for i, entry in enumerate(result) if entry["role"] == "user"), len(result))
    return result[first:]


def _failed_attempt(conn, tenant, chat_id, message_id):
    """The messages Try again replaces: the user message and what its turn kept. None when
    that turn answered, prepared a change or is still marked running: work is never hidden,
    and a retry is never refused for it (assistant 4)."""
    row = store.message(conn, tenant, chat_id, message_id)
    body = row["body"] if row is not None else {}
    state = body.get("turn") or {}
    if (
        state.get("state") not in ("failed", "cancelled")
        or state.get("proposal_id")
        or body.get("replaced_by")
    ):
        return []
    return [str(row["id"]), *filter(None, [state.get("assistant_message_id")])]


def begin(request, tenant, chat_id, body):
    """Store the user message (with its receipt); the new Turn, or replayed events."""
    with request.app.state.db.transaction() as conn:
        actor, _, role = authorize(conn, request, tenant, mutation=True)
        chat = store.chat(conn, tenant, actor["id"], chat_id, lock=True)
        key = scope(tenant, actor)
        stored, fp = command_result(conn, key, body.command_id, fingerprint(chat_id, body))
        if stored is not None:
            return replay_events(conn, tenant, actor["id"], chat_id, stored)
        tenant_row = conn.execute(
            "SELECT id,kind,name FROM tenants WHERE id=%s", (tenant,)
        ).fetchone()
        label, screen = prompt.read_screen(conn, tenant, body.context.model_dump())
        first = conn.execute(
            "SELECT NOT EXISTS(SELECT 1 FROM assistant_messages WHERE tenant_id=%s AND chat_id=%s"
            " AND role='user') AS first",
            (tenant, chat_id),
        ).fetchone()["first"]
        now = store.now(conn)
        # Writing again cancels the chat's waiting changes, in this transaction, so
        # only the card this message leads to can be approved (REV-81, assistant 6).
        cancelled = [
            str(row["id"]) for row in store.cancel_waiting(conn, tenant, chat_id, "message")
        ]
        state = {"state": "running", "started_at": now.isoformat()}
        if cancelled:
            state["cancelled_proposal_ids"] = cancelled
        replaced = (
            _failed_attempt(conn, tenant, chat_id, body.replaces_message_id)
            if body.replaces_message_id
            else []
        )
        if replaced:
            state["replaced_message_ids"] = replaced
        user = store.insert_message(
            conn,
            tenant,
            chat_id,
            "user",
            {"text": body.text, "context_label": label, "screen": screen, "turn": state},
            body.command_id,
        )
        if replaced:
            memory.lock(conn, tenant, actor["id"])
            store.mark_replaced(conn, tenant, chat_id, replaced, user["id"])
        title = store.title_from(body.text) if first and chat["title"] == store.NEW_CHAT else None
        store.touch(conn, tenant, chat_id, title)
        save_result(
            conn, key, body.command_id, fp, {"data": {"message_id": str(user["id"])}, "meta": {}}
        )
        rows = store.messages(conn, tenant, chat_id, last=HISTORY)
        return Turn(
            request=request,
            tenant_id=tenant,
            chat_id=chat_id,
            actor=dict(actor),
            role=role,
            tenant={"kind": tenant_row["kind"], "name": tenant_row["name"]},
            command_id=body.command_id,
            user_message=user,
            screen=screen,
            history=_history(conn, tenant, chat_id, rows),
            known=_known(conn, tenant, chat_id),
            shown=memory.shown(rows),
            offered=memory.offered(store.replies_with_buttons(conn, tenant, chat_id)),
            memory=memory.read(conn, tenant, actor["id"], body.text),
            given_name=title,
        )


def counted(data):
    """How many results a tool returned, when its data says so. The list routes give their
    total as text."""
    if not isinstance(data, dict):
        return None
    for name in ("total", "count", "shown"):
        value = data.get(name)
        if isinstance(value, str) and value.isdecimal():
            return int(value)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return next((len(value) for value in data.values() if isinstance(value, list)), None)


def _storable(value):
    """What a model wrote as PostgreSQL's JSON takes it: without control characters, lone
    surrogates and numbers that aren't one."""
    if isinstance(value, str):
        return blocks.clean(value)
    if isinstance(value, dict):
        return {blocks.clean(str(key)): _storable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_storable(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def recorded(entries):
    """The turn's tool calls for the review service, at most ``RECORD_LIMIT``: arguments
    are left out first, from the last call back (assistant 4)."""
    record = [_storable(entry) for entry in entries]
    for entry in reversed(record):
        if len(json.dumps(record, default=str).encode()) <= RECORD_LIMIT:
            break
        entry.pop("arguments", None)
    return record


def fitted(steps, content):
    """Blocks whose ``message`` event stays under the stream's event bound: display
    blocks are dropped from the end first, then text."""
    content = list(content)
    while content and len(json.dumps({"steps": steps, "blocks": content}, default=str)) > (
        EVENT_LIMIT - 2048
    ):
        content.pop()
    return content


def finish(turn, *, text=None, error=None, outcome):
    """Store the reply and the turn's result; (message view, proposal view, IDs of the
    waiting proposals the new one replaced)."""
    with request_budget(DB_SECONDS), turn.request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, turn.request, turn.tenant_id)
        store.chat(conn, turn.tenant_id, actor["id"], turn.chat_id, lock=True)
        reply = proposal = None
        replaced = []
        # A failed or stopped turn saves nothing about the user (REV-82, assistant 13).
        receipts, undo, remembered = memory.save(
            conn, turn, answered=text is not None and error is None
        )
        if text is not None or turn.steps:
            content = receipts + (blocks.text_blocks(text, turn.known) if text else [])
            reply = store.insert_message(
                conn,
                turn.tenant_id,
                turn.chat_id,
                "assistant",
                {
                    "steps": turn.steps,
                    "blocks": fitted(turn.steps, content + turn.blocks),
                    "refs": sorted(list(ref) for ref in turn.new_refs),
                    "model_text": blocks.clean(text) if text else "",
                    # On the server only: what Undo puts back.
                    **({"memory": undo} if undo else {}),
                },
                turn.command_id,
            )
        if reply is not None and turn.proposal is not None and error is None:
            # The user wrote again while this turn ran (another tab, another process):
            # that message already cancelled the waiting cards, so this one is born
            # cancelled too (REV-81).
            later = store.later_user_message(
                conn, turn.tenant_id, turn.chat_id, turn.user_message.get("seq")
            )
            if not later:
                # One waiting card per chat: this card replaces any that waits, such as
                # one Prepare again stored while the turn ran (REV-81).
                replaced = [
                    str(row["id"])
                    for row in store.cancel_waiting(
                        conn, turn.tenant_id, turn.chat_id, "newer_change"
                    )
                ]
            proposal = store.insert_proposal(
                conn,
                turn.tenant_id,
                turn.chat_id,
                reply["id"],
                actor["id"],
                turn.proposal["title"],
                turn.proposal,
            )
            if later:
                (proposal,) = store.cancel_waiting(
                    conn, turn.tenant_id, turn.chat_id, "message", proposal_id=proposal["id"]
                )
        body = dict(turn.user_message["body"])
        body["turn"] = {
            **body["turn"],
            "state": outcome,
            "error": error,
            "assistant_message_id": str(reply["id"]) if reply else None,
            "proposal_id": str(proposal["id"]) if proposal else None,
        }
        if replaced:
            # Kept with the turn, so a retried message replays them (proposal event).
            body["turn"]["replaced_proposal_ids"] = replaced
        if turn.record:
            # On the server only: no route or event returns it (assistant 4).
            body["turn"]["tools"] = recorded(turn.record)
        store.update_body(conn, turn.tenant_id, turn.chat_id, turn.user_message["id"], body)
        store.touch(conn, turn.tenant_id, turn.chat_id)
        now = store.now(conn)
        result = (
            views.message(reply) if reply else None,
            views.proposal(proposal, now) if proposal else None,
            replaced,
        )
    memory.record(remembered)
    return result


def save_name(turn, name):
    with request_budget(DB_SECONDS), turn.request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, turn.request, turn.tenant_id)
        return store.name_chat(
            conn, turn.tenant_id, actor["id"], turn.chat_id, turn.given_name, name
        )


def invalid_text(tool, error):
    """What was wrong with the arguments: the fields, and for the memory tools, whose
    fields depend on each other, the rule that was broken."""
    paths = sorted({".".join(map(str, e["loc"])) or "arguments" for e in error.errors()})
    rules = [e["msg"].removeprefix("Value error, ") for e in error.errors() if not e["loc"]]
    return ", ".join(paths) + (f" ({'; '.join(rules)})" if tool.kind == "memory" and rules else "")


def run_tool(tool, turn, args):
    with request_budget(DB_SECONDS):
        return tool.run(turn, args)


# The turn loop -------------------------------------------------------------------


class Runner:
    def __init__(self, turn, assistant, queue):
        self.turn, self.assistant, self.queue = turn, assistant, queue
        self.names = set(registry_names())

    async def put(self, text):
        await self.queue.put(text)

    async def step(self, step):
        self.turn.steps = [s for s in self.turn.steps if s["id"] != step["id"]] + [dict(step)]
        await self.put(event("step", step))

    async def asked(self, name, request, deadline):
        """Why the user didn't ask to remember or forget, or None when they did: the call
        quotes their message, and one small model call that sees only that message and the
        user's notes agrees (assistant 13)."""
        known = self.turn.memory
        if not memory.quoted(self.turn, request):
            return memory.NOT_QUOTED
        if known.verdict is None:
            known.verdict = {}
            messages = memory.check_messages(memory.said(self.turn), known)
            limit = min(deadline, monotonic() + memory.CHECK_SECONDS)
            try:
                reply = await self.model(memory.CHECK_PROMPT, messages, [memory.VERDICT], limit)
            except TurnFailed:
                if monotonic() >= deadline:
                    raise
            else:
                known.verdict = memory.verdict(reply) or {}
        if not known.verdict:
            return memory.NOT_CHECKED
        return None if known.verdict[name] else memory.NOT_ASKED

    async def call(self, tools, call, deadline):
        turn = self.turn
        TOOL_CALLS.labels(call.name if call.name in self.names else "refused").inc()
        entry = {"tool": str(call.name)[:64]}
        if call.name not in MEMORY_TOOLS:
            entry["arguments"] = call.arguments
        turn.record.append(entry)

        def error(message):
            # What a memory tool says after its first sentence can name what is known about
            # the user, and Clear everything doesn't reach the record.
            kept = message.split(". ")[0] if call.name in MEMORY_TOOLS else message
            entry["error"] = kept[:200]
            return error_text(call.name, message)

        tool = tools.get(call.name)
        if tool is None:
            return error("This tool doesn't exist or isn't available to this user.")
        if tool.kind == "propose" and turn.proposal is not None:
            return error("A change was already prepared in this message.")
        arguments = call.arguments
        if tool.kind == "propose" and selection.asked(arguments):
            selected = selection.of(turn.screen)
            if not selected:
                return error(selection.NOTHING_SELECTED)
            arguments = selection.fill(arguments, selected)
        try:
            args = tool.Args.model_validate(arguments)
        except ValidationError as invalid:
            return error("Invalid arguments: " + invalid_text(tool, invalid))
        if tool.kind == "memory":
            refused = await self.asked(tool.name, args.request, deadline)
            if refused:
                return error(refused)
        step = None
        if tool.label:
            step = {"id": f"step-{len(turn.steps) + 1}", "state": "running", "label": tool.label}
            detail = tool.detail(args) if tool.detail else None
            if detail:
                step["detail"], step["detail_kind"] = detail
            await self.step(step)
        left = deadline - monotonic()
        try:
            if left <= 0:
                raise TimeoutError
            outcome = await asyncio.wait_for(asyncio.to_thread(run_tool, tool, turn, args), left)
        except TimeoutError:
            entry["error"] = "assistant_timeout"
            if step:
                await self.step({**step, "state": "failed"})
            raise TurnFailed("assistant_timeout") from None
        except (ToolRefused, AppError, CELValidationError, CELUnavailableError) as failure:
            if step:
                await self.step({**step, "state": "failed"})
            if isinstance(failure, ToolRefused):
                message = str(failure)
            elif isinstance(failure, AppError):
                message = f"{failure.code}: {failure.message}"
            elif isinstance(failure, CELValidationError):
                message = "invalid_cel: The CEL expression is invalid."
            else:
                message = "cel_unavailable: CEL checking is unavailable right now."
            return error(message)
        entry["results"] = counted(outcome.data)
        if step:
            await self.step({**step, "state": "done"})
        refs = {(kind, str(identifier)) for kind, identifier in outcome.refs}
        turn.known |= refs
        turn.new_refs |= refs
        turn.blocks += outcome.blocks
        if outcome.proposal is not None:
            turn.proposal = outcome.proposal
        return result_text(call.name, outcome.data)

    async def model(self, system, messages, specs, deadline):
        left = deadline - monotonic()
        if left <= 0:
            raise TurnFailed("assistant_timeout")
        limit = min(MODEL_CALL_SECONDS, left)
        started = monotonic()
        try:
            async with asyncio.timeout(limit):
                return await self.assistant.client.complete(system, messages, specs, timeout=limit)
        except TimeoutError:
            turn_over = left <= MODEL_CALL_SECONDS
            raise TurnFailed(
                "assistant_timeout" if turn_over else "assistant_model_unavailable"
            ) from None
        except ModelUnavailable:
            raise TurnFailed("assistant_model_unavailable") from None
        finally:
            spent = monotonic() - started
            self.turn.model_seconds += spent
            MODEL_SECONDS.labels(self.assistant.provider).observe(spent)

    async def name_chat(self):
        """Name a new chat while its first message is answered (assistant 9). Whatever goes
        wrong, the answer is unaffected and the chat keeps the message as its name."""
        turn = self.turn
        body = turn.user_message["body"]
        asked = chat_name.messages(
            body["text"], body["context_label"], len(selection.of(turn.screen))
        )
        try:
            reply = await self.model(
                chat_name.PROMPT, asked, [chat_name.TOOL], monotonic() + chat_name.SECONDS
            )
            name = chat_name.name(reply)
            if name is None:
                log.warning("A chat kept its first message as its name: the model gave none")
            elif await asyncio.to_thread(save_name, turn, name):
                await self.put(event("chat", {"title": name}))
        except Exception as failure:
            reason = failure.code if isinstance(failure, TurnFailed) else type(failure).__name__
            log.warning("A chat kept its first message as its name: %s", reason)

    async def run(self):
        naming = asyncio.create_task(self.name_chat()) if self.turn.given_name else None
        try:
            await self.answer()
            if naming is not None:
                await naming
        finally:
            if naming is not None:
                naming.cancel()  # nothing runs after the request
        await self.put(event("done", {}))
        await self.put(END)

    async def answer(self):
        turn = self.turn
        started = monotonic()
        deadline = started + TURN_SECONDS
        outcome, error, storing = "failed", None, None
        try:
            knew = memory.step(turn.memory)
            if knew:
                await self.step(knew)
            tools = {**available(turn.request, turn.role), **memory.tools(turn.memory)}
            specs = [tool.spec() for tool in tools.values()]
            system = prompt.system_prompt(
                actor=turn.actor,
                role=turn.role,
                tenant=turn.tenant,
                screen=turn.screen,
                known=memory.prompt_lines(turn.memory),
            )
            messages = list(turn.history)
            # The answer is the last text the model wrote in this turn: a model can
            # write it next to a tool call and then end with an empty reply.
            answer = ""
            while True:
                reply = await self.model(system, messages, specs, deadline)
                if reply.text.strip():
                    answer = reply.text
                if not reply.tool_calls:
                    break
                messages.append(
                    {"role": "assistant", "text": reply.text, "tool_calls": list(reply.tool_calls)}
                )
                for call in reply.tool_calls:
                    turn.tool_calls += 1
                    if turn.tool_calls > MAX_TOOL_CALLS:
                        raise TurnFailed("assistant_tool_limit")
                    content = await self.call(tools, call, deadline)
                    messages.append(
                        {"role": "tool", "id": call.id, "name": call.name, "content": content}
                    )
            if not answer and not turn.memory.changes:
                # No text in the whole turn is a malformed answer (assistant 10), unless
                # a receipt is the answer (assistant 4).
                raise TurnFailed("assistant_model_unavailable")
            outcome = "proposed" if turn.proposal is not None else "answered"
            # Shielded: its thread commits even if the client leaves meanwhile.
            storing = asyncio.ensure_future(
                asyncio.to_thread(finish, turn, text=answer, outcome="done")
            )
            message, proposal, replaced = await asyncio.shield(storing)
            await self.put(event("message", {"message": message}))
            if proposal is not None:
                await self.put(proposal_event(proposal, replaced))
        except asyncio.CancelledError:
            if storing is not None:
                # The client left while the reply was being stored: once it commits,
                # the turn is finished and is not finished a second time.
                try:
                    await storing
                except Exception:
                    storing = None
            if storing is None:
                outcome = "cancelled"
                try:
                    await asyncio.to_thread(finish, turn, error=None, outcome="cancelled")
                except Exception:
                    pass
            raise
        except Exception as failure:
            error = failure.code if isinstance(failure, TurnFailed) else "assistant_failed"
            outcome = "failed"
            try:
                message, _, _ = await asyncio.to_thread(finish, turn, error=error, outcome="failed")
                if message is not None:
                    await self.put(event("message", {"message": message}))
            except Exception:
                pass
            await self.put(error_event(error))
        finally:
            TURNS.labels(outcome).inc()
            log_event(
                log,
                "assistant_turn",
                ok=False if outcome == "failed" else None,
                chat_id=turn.chat_id,
                turn_id=str(turn.user_message["id"]),
                outcome=outcome,
                error_code=error,
                steps=len(turn.steps),
                tool_calls=turn.tool_calls,
                model_seconds=round(turn.model_seconds, 3),
                duration=round(monotonic() - started, 3),
            )


class TurnStream:
    """The turn's event stream. Closing it (the client left or the response ended)
    cancels the turn; nothing runs after the request."""

    def __init__(self, request, turn, assistant, admission):
        self.request, self.turn, self.assistant, self.admission = (
            request,
            turn,
            assistant,
            admission,
        )
        self.producer = None

    def close(self):
        if self.producer is not None and not self.producer.done():
            self.producer.cancel()
        self.admission.release()

    async def events(self):
        queue = asyncio.Queue()
        try:
            yield turn_event(self.turn.user_message)
            self.producer = asyncio.create_task(Runner(self.turn, self.assistant, queue).run())
            pinged = monotonic()
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=1)
                except TimeoutError:
                    item = None
                if item is END:
                    break
                if item is not None:
                    yield item
                if monotonic() - pinged >= PING_SECONDS:
                    yield PING
                    pinged = monotonic()
                if item is None and await self.request.is_disconnected():
                    break
        finally:
            producer = self.producer
            if producer is not None and not producer.done():
                producer.cancel()
                # The cancelled turn stores what finished before the response ends.
                with anyio.CancelScope(shield=True):
                    await asyncio.wait({producer}, timeout=DB_SECONDS + 5)
            self.admission.release()


async def replay(events):
    for item in events:
        yield item
