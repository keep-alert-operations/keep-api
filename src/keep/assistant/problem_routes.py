"""What the assistant got wrong, for global super admins (REV-82, assistant 15).

The list works while the assistant is off or its review service has stopped.
"""

from __future__ import annotations

import logging
import os
from typing import Annotated, Literal

from fastapi import APIRouter, Path, Query, Request
from pydantic import Field

from keep.assistant import problems
from keep.assistant.routes import CommandBody
from keep.identity.authentication import authenticate
from keep.observability import log_event
from keep.serialization import wire
from keep.shared.cursors import Cursor
from keep.shared.errors import AppError
from keep.shared.transactions import command_result, save_result

log = logging.getLogger("keep.assistant")

router = APIRouter(prefix="/api/admin/assistant", tags=["administration"])
State = Literal[problems.STATES]


class StateBody(CommandBody):
    state: State
    expected_revision: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,9}$")]


def administrator(conn, request, *, mutation=False):
    actor, session = authenticate(conn, request, mutation=mutation)
    if not actor["super_admin"]:
        raise AppError("forbidden", "Global administration is required.", 403)
    return actor, session


@router.get("/problems")
def list_problems(
    request: Request,
    state: State = "open",
    came_back: bool = False,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query(min_length=1, max_length=4096)] = None,
):
    """The assistant's problems, most frequent first, and the review service's state."""
    assistant = getattr(request.app.state, "assistant", None)
    settings = request.app.state.settings
    with request.app.state.db.transaction() as conn:
        actor, session = administrator(conn, request)
        codec = Cursor(
            settings.cipher(),
            {
                "collection": "assistant-problems",
                "filters": {"state": state, "came_back": came_back},
                "actor": str(actor["id"]),
                "session": bytes(session["handle_hash"]).hex(),
                "epoch": settings.deployment_epoch,
            },
            conn.execute("SELECT clock_timestamp() AS now").fetchone()["now"],
        )
        after = codec.decode(cursor)["position"] if cursor else None
        rows = problems.page(conn, state, came_back, limit, after)
        counts = problems.counts(conn, state)
        service = problems.service(conn, assistant is not None)
    more = len(rows) > limit
    rows = rows[:limit]
    last = rows[-1] if more else None
    return {
        "data": wire([problems.view(row) for row in rows]),
        "meta": {
            "next_cursor": codec.encode([last["times"], last["last_seen_at"], last["number"]])
            if last
            else None,
            "counts": wire(counts),
            "service": wire(service),
            "build": os.environ.get("KEEP_SERVICE_VERSION") or None,
            "model": assistant.client.model if assistant is not None else None,
        },
    }


@router.post("/problems/{number}/state")
def change_state(number: Annotated[int, Path(ge=1, lt=2**63)], body: StateBody, request: Request):
    """Mark a problem fixed, dismiss it or reopen it."""
    with request.app.state.db.transaction() as conn:
        actor, _ = administrator(conn, request, mutation=True)
        key = f"{actor['id']}:assistant-problem"
        payload = {"number": str(number), **body.model_dump()}
        stored, fingerprint = command_result(conn, key, body.command_id, payload)
        if stored is not None:
            return stored
        row, outcome = problems.change(
            conn, number, body.state, actor["id"], body.expected_revision
        )
        result = {"data": problems.view(row), "meta": {}}
        answer = save_result(conn, key, body.command_id, fingerprint, result)
    if outcome is not None:
        log_event(
            log, "assistant_problem", problem_number=number, outcome=outcome, reason=row["type"]
        )
    return answer
