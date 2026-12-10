"""The alerts the user selected in a list (REV-80, assistant 2 and 4).

Each message names the ticked alerts. keep-api keeps the ones the user can read, tells
the model only how many there are, and puts their IDs in place of ``"selected"`` when the
model prepares a change, so the model never copies IDs for the whole selection.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator, Field

from keep.models import uuid_string

MAX_SELECTED = 100
SELECTED = "selected"
NOTHING_SELECTED = "No alerts are selected. Ask the user which alerts they mean."


def _ids(values):
    return list(dict.fromkeys(uuid_string(value) for value in values))


SelectedAlertIds = Annotated[list[str], Field(max_length=MAX_SELECTED), AfterValidator(_ids)]


def _found(conn, tenant, alert_ids, columns):
    """The tenant's alerts among ``alert_ids`` that are not retired, in that order."""
    if not alert_ids:
        return []
    found = conn.execute(
        f"""SELECT {columns} FROM alerts a
        JOIN alert_identities i ON i.id=a.id AND i.tenant_id=a.tenant_id
        WHERE a.tenant_id=%s AND a.id=ANY(%s::uuid[]) AND i.retired_at IS NULL""",
        (tenant, list(alert_ids)),
    ).fetchall()
    by_id = {str(row["id"]): row for row in found}
    return [by_id[alert_id] for alert_id in alert_ids if alert_id in by_id]


def revisions(conn, tenant, alert_ids):
    """{alert ID: current revision} of the selected alerts ``conn``'s user can read."""
    found = _found(conn, tenant, alert_ids, "a.id,a.revision")
    return {str(row["id"]): str(row["revision"]) for row in found}


def rows(conn, tenant, alert_ids):
    """The selected alerts' stored rows."""
    return _found(conn, tenant, alert_ids, "a.*")


def of(screen):
    """The selected alerts of a message, from its stored screen."""
    return screen.get("selected_alert_ids") or []


def asked(arguments):
    """Whether a change names ``"selected"`` among its alerts."""
    ids = arguments.get("alert_ids") if isinstance(arguments, dict) else None
    return isinstance(ids, list) and SELECTED in ids


def fill(arguments, selected):
    """The change's arguments with ``"selected"`` replaced by the selected alerts."""
    if not asked(arguments):
        return arguments
    result = []
    for value in arguments["alert_ids"]:
        for alert_id in selected if value == SELECTED else [value]:
            if alert_id not in result:
                result.append(alert_id)
    return {**arguments, "alert_ids": result}
