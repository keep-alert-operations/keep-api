"""Approve, cancel, prepare again and undo a proposal (REV-79, assistant 6 and 7).

Approve moves the proposal to ``approving`` and runs its items in order, each as the
existing Keep command with the ``command_id`` and expected revision stored with the
item, under the user's authorization at that moment and inside ``via_context`` so
history records ``via: "assistant"``. Each item's result is stored as it finishes.
A 4xx from the command becomes a ``not_applied`` result with a readable reason; a
5xx ends the request with the proposal still ``approving``, and a retried approve
continues from the stored results (``approving`` never expires).

Pressing Undo is the user's approval of the inverse change: it is stored already
``approving``, and the panel runs it with approve at once.

The answer also holds the current revisions of the alerts selected in the list (REV-80),
so the list's next bulk command doesn't conflict with the change just made. They are read
for every answer, also a replayed one, and never stored.
"""

from __future__ import annotations

import logging
from time import monotonic

from keep.access import ROLE_RANK, authorize
from keep.observability import log_event
from keep.shared.errors import AppError
from keep.shared.transactions import command_result, save_result
from keep.shared.via import via_context

from keep.assistant import blocks, selection, store, views
from keep.assistant.operations import (
    Context,
    ProposalRefused,
    apply_edits,
    load,
    reason_for,
    rebuild,
    undo_of,
)
from keep.assistant.runtime import ITEMS

log = logging.getLogger("keep.assistant")


def not_pending():
    return AppError("proposal_not_pending", "This change is no longer waiting for approval.", 409)


def scope(tenant, actor, operation):
    return f"{tenant}:{actor['id']}:assistant-{operation}"


def _tenant(conn, tenant):
    row = conn.execute("SELECT kind,name FROM tenants WHERE id=%s", (tenant,)).fetchone()
    return {"kind": row["kind"], "name": row["name"]}


def _context(conn, request, tenant, actor, role):
    return Context(request, tenant, dict(actor), role, _tenant(conn, tenant))


def run_item(request, ctx, item):
    """Run one approved item; its result. 5xx errors propagate (the approval stops)."""
    operation = load()[item["kind"]]
    try:
        if item.get("changed_since"):
            raise AppError("revision_conflict", "It changed after the assistant's change.", 409)
        operation.execute(request, ctx, item)
    except AppError as error:
        if error.status >= 500:
            raise
        result = {"outcome": "not_applied", "code": error.code, "reason": reason_for(error)}
        if error.code == "revision_conflict":
            try:
                with request.app.state.db.transaction() as conn:
                    authorize(conn, request, ctx.tenant_id)
                    reason, now = operation.conflict(conn, ctx, item)
            except AppError:
                return result
            result["reason"] = reason
            if now:
                result["now"] = now
        return result
    return {"outcome": "applied"}


def final_state(items):
    applied = sum(1 for item in items if item["result"]["outcome"] == "applied")
    if applied == len(items):
        return "applied", applied
    return ("partial" if applied else "not_applied"), applied


def with_revisions(conn, tenant, body, answer):
    """The approve answer plus current alert revisions (assistant 5).

    They cover the selected alerts and the alerts on the card: the user may tick one of
    those while the change runs, or before the list rereads.
    """
    targets = [item["target"] for item in answer["data"]["items"]]
    on_card = [t["id"] for t in targets if t["type"] == "alert" and t.get("id")]
    alert_ids = list(dict.fromkeys([*(body.selected_alert_ids or ()), *on_card]))
    if not alert_ids:
        return answer
    current = selection.revisions(conn, tenant, alert_ids)
    return {**answer, "meta": {**answer["meta"], "alert_revisions": current}}


def approve(request, tenant, proposal_id, body):
    started = monotonic()
    db = request.app.state.db
    payload = {
        "target": proposal_id,
        "edits": [edit.model_dump(exclude_none=True) for edit in body.edits or ()],
    }
    with db.transaction() as conn:
        actor, _, role = authorize(conn, request, tenant, mutation=True)
        key = scope(tenant, actor, "approve")
        stored, fingerprint = command_result(conn, key, body.command_id, payload)
        if stored is not None:
            return with_revisions(conn, tenant, body, stored)
        row = store.proposal(conn, tenant, actor["id"], proposal_id, lock=True)
        state = views.state_of(row, store.now(conn))
        document = row["items"]
        if state == "pending":
            apply_edits(document, body.edits)
            store.update_proposal(conn, tenant, proposal_id, state="approving", document=document)
        elif state != "approving":
            raise not_pending()
        ctx = _context(conn, request, tenant, actor, role)
        if document.get("direct"):
            ctx.decision = "pressed Undo"
    with via_context(proposal_id):
        for item in document["items"]:
            if item.get("result"):
                continue  # finished in an earlier attempt
            item["result"] = run_item(request, ctx, item)
            with db.transaction() as conn:
                authorize(conn, request, tenant)
                store.record_result(conn, tenant, proposal_id, item["index"], item["result"])
            ITEMS.labels(item["result"]["outcome"]).inc()
    with db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant, mutation=True)
        stored, fingerprint = command_result(conn, key, body.command_id, payload)
        if stored is not None:
            return with_revisions(conn, tenant, body, stored)
        row = store.proposal(conn, tenant, actor["id"], proposal_id, lock=True)
        items = row["items"]["items"]
        outcome, applied = final_state(items)
        if row["state"] == "approving":
            row = store.update_proposal(conn, tenant, proposal_id, state=outcome, decided=True)
        result = save_result(
            conn,
            key,
            body.command_id,
            fingerprint,
            {"data": views.proposal(row, store.now(conn)), "meta": {}},
        )
        # Read after the items committed: links and an incident that resolved with its
        # last alert also advance revisions of alerts the change doesn't name.
        result = with_revisions(conn, tenant, body, result)
    log_event(
        log,
        "assistant_approval",
        ok=outcome != "not_applied",
        proposal_id=proposal_id,
        outcome=outcome,
        items_applied=applied,
        items_not_applied=len(items) - applied,
        duration=round(monotonic() - started, 3),
    )
    return result


def cancel(request, tenant, proposal_id, body):
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant, mutation=True)
        key = scope(tenant, actor, "cancel")
        stored, fingerprint = command_result(conn, key, body.command_id, {"target": proposal_id})
        if stored is not None:
            return stored
        row = store.proposal(conn, tenant, actor["id"], proposal_id, lock=True)
        state = views.state_of(row, store.now(conn))
        if state == "pending":
            row = store.update_proposal(conn, tenant, proposal_id, state="cancelled", decided=True)
        elif state != "cancelled":
            raise not_pending()
        return save_result(
            conn,
            key,
            body.command_id,
            fingerprint,
            {"data": views.proposal(row, store.now(conn)), "meta": {}},
        )


PREPARED_AGAIN = (
    "I prepared this change again with the current values. Nothing changes until you approve it."
)
UNDO = "Here is the undo."


def _new_proposal(request, tenant, proposal_id, body, operation, build, text):
    """A new assistant message holding a new proposal: {message, proposal}. It waits for
    approval, except an Undo, which the user approved by pressing it."""
    with request.app.state.db.transaction() as conn:
        actor, _, role = authorize(conn, request, tenant, mutation=True)
        key = scope(tenant, actor, operation)
        stored, fingerprint = command_result(conn, key, body.command_id, {"target": proposal_id})
        if stored is not None:
            return stored
        if ROLE_RANK[role] < ROLE_RANK["edit"]:
            raise AppError("forbidden", "Changes need edit access in this tenant.", 403)
        found = store.proposal(conn, tenant, actor["id"], proposal_id)
        store.chat(conn, tenant, actor["id"], found["chat_id"], lock=True)
        row = store.proposal(conn, tenant, actor["id"], proposal_id)
        ctx = _context(conn, request, tenant, actor, role)
        try:
            document = build(conn, ctx, row)
        except ProposalRefused as error:
            raise AppError("nothing_to_change", str(error), 409) from None
        message = store.insert_message(
            conn,
            tenant,
            row["chat_id"],
            "assistant",
            {
                "steps": [],
                "blocks": blocks.text_blocks(text, set()),
                "refs": [],
                "model_text": text,
            },
            body.command_id,
        )
        replaced = []
        if not document.get("direct"):
            # One waiting card per chat (REV-81): the new card replaces any that waits,
            # the one it was built from included.
            replaced = [
                str(waiting["id"])
                for waiting in store.cancel_waiting(conn, tenant, row["chat_id"], "newer_change")
            ]
        created = store.insert_proposal(
            conn, tenant, row["chat_id"], message["id"], actor["id"], document["title"], document
        )
        if document.get("direct"):
            created = store.update_proposal(conn, tenant, created["id"], state="approving")
        store.touch(conn, tenant, row["chat_id"])
        result: dict[str, object] = {
            "message": views.message(message),
            "proposal": views.proposal(created, store.now(conn)),
        }
        if replaced:
            result["cancelled_proposal_ids"] = replaced
        return save_result(conn, key, body.command_id, fingerprint, {"data": result, "meta": {}})


def prepare_again(request, tenant, proposal_id, body):
    return _new_proposal(
        request,
        tenant,
        proposal_id,
        body,
        "prepare-again",
        lambda conn, ctx, row: rebuild(conn, ctx, row["items"]),
        PREPARED_AGAIN,
    )


def undo(request, tenant, proposal_id, body):
    def build(conn, ctx, row):
        state = views.state_of(row, store.now(conn))
        if state not in ("applied", "partial"):
            raise AppError("nothing_to_undo", "Only an applied change can be undone.", 409)
        try:
            return undo_of(conn, ctx, row["id"], row["title"], row["items"])
        except ProposalRefused as error:
            raise AppError("nothing_to_undo", str(error), 409) from None

    return _new_proposal(request, tenant, proposal_id, body, "undo", build, UNDO)
