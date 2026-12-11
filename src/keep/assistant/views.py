"""Response shapes of the assistant routes and stream events (REV-79, assistant 5)."""

from __future__ import annotations

from keep.serialization import wire

from keep.assistant import selection
from keep.assistant.operations import can_undo, public_item

FINAL = ("applied", "partial", "not_applied", "cancelled", "expired")


def chat(row):
    return wire(
        {
            "id": row["id"],
            "title": row["title"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
    )


def listed_chat(row):
    return {
        **chat(row),
        "applied_items": int(row["applied_items"]),
        "pending_proposals": int(row["pending_proposals"]),
    }


def message(row):
    body = row["body"]
    view = {"id": str(row["id"]), "role": row["role"], "created_at": wire(row["created_at"])}
    if row["role"] == "user":
        view["text"] = body.get("text", "")
        if body.get("context_label"):
            view["context_label"] = body["context_label"]
        selected = selection.of(body.get("screen") or {})
        if selected:
            view["selected_alerts"] = len(selected)
    else:
        view["steps"] = body.get("steps", [])
        view["blocks"] = body.get("blocks", [])
    return view


def state_of(row, now):
    """A pending proposal past its expiry reads as expired; approving never expires."""
    if row["state"] == "pending" and now >= row["expires_at"]:
        return "expired"
    return row["state"]


def proposal(row, now):
    document = row["items"]
    state = state_of(row, now)
    view = {
        "id": str(row["id"]),
        "chat_id": str(row["chat_id"]),
        "message_id": str(row["message_id"]),
        "state": state,
        "title": row["title"],
        "icon": document["icon"],
        "created_at": wire(row["created_at"]),
        "expires_at": wire(row["expires_at"]),
        "items": [public_item(item) for item in document["items"]],
        "can_undo": can_undo(state, document),
    }
    if row["decided_at"] is not None:
        view["decided_at"] = wire(row["decided_at"])
    elif state == "expired":
        view["decided_at"] = wire(row["expires_at"])
    for key in ("summary", "footnote", "actions", "undo_of"):
        if document.get(key):
            view[key] = document[key]
    if document.get("cancelled_by_message"):
        view["cancelled_by_message"] = True  # a later user message cancelled it (REV-81)
    return view
