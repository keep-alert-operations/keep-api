"""The eight alert operations (REV-79, assistant 3 and 7).

Each item runs one alert command, ``POST /alerts/{id}/commands`` or the note routes,
by calling its route handler with the approval request. Previews read the alert row
whose ``revision`` becomes the item's expected revision, so the old values shown are
the ones that revision guards.
"""

from __future__ import annotations

from datetime import datetime, timedelta, UTC
from typing import Annotated

from pydantic import Field, field_validator, model_validator

from keep.access import assignee
from keep.alerts.dismissal import MAX_DISMISSAL, dismissal_active
from keep.alerts.presentation import display_status
from keep.alerts.state import retained, with_current_assignee
from keep.cel.catalog import alert_name
from keep.shared.errors import AppError

from keep.assistant.operations import (
    Draft,
    Operation,
    ToolArgs,
    ago,
    person,
    register,
    row,
    unchanged_row,
    utc_text,
    uuid_text,
    word_diff,
)

AlertIds = Annotated[list[str], Field(min_length=1, max_length=100)]
ALERT_IDS = (
    "IDs of alerts a tool returned in this chat, "
    'or ["selected"] for all the alerts the user selected.'
)
NoteText = Annotated[str, Field(min_length=1, max_length=10000)]


def _ids(values):
    unique = []
    for value in values:
        uuid_text(value)
        if value not in unique:
            unique.append(value)
    return unique


def _note(value):
    if not value.strip() or "\x00" in value:
        raise ValueError("A nonblank plain-text note is required")
    return value.strip()


class Alerts(ToolArgs):
    alert_ids: AlertIds = Field(description=ALERT_IDS)
    _ids = field_validator("alert_ids")(_ids)


class AssignArgs(Alerts):
    assignee_id: str = Field(
        description="The person's ID: the user's own ID, or one find_people returned."
    )
    _assignee = field_validator("assignee_id")(uuid_text)


class DismissArgs(Alerts):
    duration_minutes: Annotated[int, Field(ge=1, le=30 * 24 * 60)] | None = Field(
        default=None, description="How long, in minutes (at most 30 days)."
    )
    until: str | None = Field(
        default=None, description="Or the end as an RFC 3339 time with an offset."
    )
    reason: Annotated[str, Field(max_length=10000)] | None = Field(
        default=None, description="Optional reason; it is added as a note."
    )

    @model_validator(mode="after")
    def one_end(self):
        if (self.duration_minutes is None) == (self.until is None):
            raise ValueError("Give exactly one of duration_minutes or until")
        if self.until is not None:
            parsed = datetime.fromisoformat(self.until.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("until needs an explicit offset")
        return self


class NoteAddArgs(Alerts):
    text: NoteText
    _text = field_validator("text")(_note)


class NoteEditArgs(ToolArgs):
    alert_id: str
    note_id: str = Field(description="A note the user wrote, from get_alert.")
    text: NoteText
    _alert = field_validator("alert_id")(uuid_text)
    _note_id = field_validator("note_id")(uuid_text)
    _text = field_validator("text")(_note)


def target_of(alert):
    return {
        "type": "alert",
        "id": str(alert["id"]),
        "title": alert_name(alert) or alert.get("message") or "Alert",
        "severity": alert.get("severity"),
    }


def _now(conn):
    return conn.execute("SELECT clock_timestamp() AS now").fetchone()["now"]


def _status_rows(conn, ctx, before, after):
    """Status and Owner rows for an alert command (old → new, or unchanged)."""
    old_status, new_status = display_status(before), display_status(after)
    rows = [
        row("Status", "status", old=old_status, new=new_status)
        if old_status != new_status
        else unchanged_row("Status", "status", new_status)
    ]
    old_owner, new_owner = before.get("assignee_id"), after.get("assignee_id")
    if str(old_owner) != str(new_owner):
        rows.append(
            row(
                "Owner",
                "person",
                old=person(conn, ctx, old_owner),
                new=person(conn, ctx, new_owner),
            )
        )
    return rows


def _alert(conn, ctx, alert_id):
    return with_current_assignee(conn, retained(conn, ctx.tenant_id, alert_id))


def _command(request, ctx, item):
    from keep.alerts.routes import command
    from keep.models import AlertCommand

    body = AlertCommand.model_validate(
        {
            "command_id": item["command_id"],
            "expected_revision": item["expected_revision"],
            **item["payload"],
        }
    )
    command(ctx.tenant_id, item["target"]["id"], body, request)


def _latest_change(conn, ctx, alert_id):
    return conn.execute(
        """SELECT actor_id,coalesce(actor_display_name,p.display_name) AS name,recorded_at
        FROM alert_activity a LEFT JOIN principals p ON p.id=a.actor_id
        WHERE a.tenant_id=%s AND a.alert_id=%s ORDER BY change_order DESC LIMIT 1""",
        (ctx.tenant_id, alert_id),
    ).fetchone()


class AlertOperation(Operation):
    target_type = "alert"
    noun = ("alert", "alerts")
    Args = Alerts

    def targets(self, args):
        return [{"alert_id": alert_id} for alert_id in args.alert_ids]

    def execute(self, request, ctx, item):
        _command(request, ctx, item)

    def conflict(self, conn, ctx, item):
        alert = _alert(conn, ctx, item["target"]["id"])
        now = [
            row("Status", "status", new=display_status(alert)),
            row("Owner", "person", new=person(conn, ctx, alert.get("assignee_id"))),
        ]
        latest = _latest_change(conn, ctx, item["target"]["id"])
        if latest is None:
            return "The alert changed after the preview was prepared.", now
        when = ago((_now(conn) - latest["recorded_at"]).total_seconds())
        who = latest["name"] if latest["actor_id"] is not None else None
        if who and str(latest["actor_id"]) == str(alert.get("assignee_id")):
            reason = f"{who} took it {when} before you {ctx.decision}."
        elif who:
            reason = f"{who} changed it {when} before you {ctx.decision}."
        else:
            reason = f"The alert changed {when} before you {ctx.decision}."
        return reason, now

    @staticmethod
    def count_text(count):
        return f"{count} alert{'s' if count != 1 else ''}"


@register
class Assign(AlertOperation):
    kind = "alert.assign"
    icon = "assign"
    tool = "propose_alert_assign"
    description = (
        "Prepare assigning alerts to a person (an eligible assignee). The user sees a "
        "preview and nothing changes until they approve it."
    )
    Args = AssignArgs

    def targets(self, args):
        return [{"alert_id": a, "assignee_id": args.assignee_id} for a in args.alert_ids]

    def title(self, conn, ctx, args, count):
        who = person(conn, ctx, args.assignee_id)
        name = "you" if who["is_you"] else who["name"]
        return f"Assign {self.count_text(count)} to {name}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        assignee(conn, ctx.tenant_id, target["assignee_id"])
        stored = retained(conn, ctx.tenant_id, target["alert_id"])
        if str(stored["assignee_id"]) == target["assignee_id"]:
            return None
        after = {**alert, "assignee_id": target["assignee_id"]}
        return Draft(
            target=target_of(alert),
            fields=_status_rows(conn, ctx, alert, after),
            expected_revision=str(stored["revision"]),
            payload={"kind": "set_assignee", "value": target["assignee_id"]},
            before={"assignee_id": str(stored["assignee_id"]) if stored["assignee_id"] else None},
        )

    def unchanged_note(self, count):
        return f"{self.count_text(count)} already assigned that way {_was(count)} left out."

    def inverse(self, item):
        previous = item["before"].get("assignee_id")
        if previous is None:
            return {"kind": "alert.unassign", "args": {"alert_id": item["target"]["id"]}}
        return {
            "kind": "alert.assign",
            "args": {"alert_id": item["target"]["id"], "assignee_id": previous},
        }

    def left(self, item):
        return {"assignee_id": item["payload"]["value"]}


@register
class Unassign(AlertOperation):
    kind = "alert.unassign"
    icon = "assign"
    tool = "propose_alert_unassign"
    description = "Prepare removing the owner of alerts. Nothing changes until the user approves."

    def title(self, conn, ctx, args, count):
        return f"Unassign {self.count_text(count)}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        stored = retained(conn, ctx.tenant_id, target["alert_id"])
        if stored["assignee_id"] is None:
            return None
        return Draft(
            target=target_of(alert),
            fields=_status_rows(conn, ctx, alert, {**alert, "assignee_id": None}),
            expected_revision=str(stored["revision"]),
            payload={"kind": "set_assignee", "value": None},
            before={"assignee_id": str(stored["assignee_id"])},
        )

    def unchanged_note(self, count):
        return f"{self.count_text(count)} without an owner {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "alert.assign",
            "args": {
                "alert_id": item["target"]["id"],
                "assignee_id": item["before"]["assignee_id"],
            },
        }

    def left(self, item):
        return {"assignee_id": item["payload"]["value"]}


@register
class Resolve(AlertOperation):
    kind = "alert.resolve"
    icon = "resolve"
    tool = "propose_alert_resolve"
    description = "Prepare resolving alerts. Nothing changes until the user approves."

    def title(self, conn, ctx, args, count):
        return f"Resolve {self.count_text(count)}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        if alert["status"] == "resolved":
            return None
        return Draft(
            target=target_of(alert),
            fields=_status_rows(conn, ctx, alert, {**alert, "status": "resolved"}),
            expected_revision=str(alert["revision"]),
            payload={"kind": "set_status", "value": "resolved"},
        )

    def unchanged_note(self, count):
        return f"{self.count_text(count)} already resolved {_was(count)} left out."

    def inverse(self, item):
        return {"kind": "alert.reopen", "args": {"alert_id": item["target"]["id"]}}


@register
class Reopen(AlertOperation):
    kind = "alert.reopen"
    icon = "reopen"
    tool = "propose_alert_reopen"
    description = (
        "Prepare reopening resolved alerts (a new occurrence, without an owner). Nothing "
        "changes until the user approves."
    )

    def title(self, conn, ctx, args, count):
        return f"Reopen {self.count_text(count)}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        if alert["status"] == "firing":
            return None
        # Reopening opens a new occurrence without an owner (alert lifecycle).
        after = {**alert, "status": "firing", "assignee_id": None}
        return Draft(
            target=target_of(alert),
            fields=_status_rows(conn, ctx, alert, after),
            expected_revision=str(alert["revision"]),
            payload={"kind": "set_status", "value": "firing"},
        )

    def unchanged_note(self, count):
        return f"{self.count_text(count)} already firing {_was(count)} left out."

    def inverse(self, item):
        return {"kind": "alert.resolve", "args": {"alert_id": item["target"]["id"]}}


def _instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)


def _wire_instant(value):
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dismissal_rows(alert, now, until, reason):
    current = alert.get("dismissed_until") if dismissal_active(alert, now) else None
    rows = [
        row(
            "Dismissed until",
            "text",
            old=utc_text(current) if current else "Not dismissed",
            new=utc_text(until),
        )
    ]
    if reason:
        rows.append(row("Reason", "note", text=reason))
    return rows


@register
class Dismiss(AlertOperation):
    kind = "alert.dismiss"
    icon = "dismiss"
    tool = "propose_alert_dismiss"
    description = (
        "Prepare dismissing firing alerts for a while (at most 30 days), with an optional "
        "reason. Nothing changes until the user approves."
    )
    Args = DismissArgs

    def offered(self, request):
        return bool(getattr(request.app.state.settings, "alert_dismissal_enabled", False))

    def targets(self, args):
        common = {
            "duration_minutes": args.duration_minutes,
            "until": args.until,
            "reason": args.reason.strip() if args.reason and args.reason.strip() else None,
        }
        return [{"alert_id": alert_id, **common} for alert_id in args.alert_ids]

    def title(self, conn, ctx, args, count):
        return f"Dismiss {self.count_text(count)}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        if alert["status"] != "firing":
            raise AppError("alert_not_firing", "Only a firing alert can be dismissed.", 422)
        now = _now(conn)
        until = (
            _instant(target["until"])
            if target.get("until")
            else (now + timedelta(minutes=target["duration_minutes"])).replace(microsecond=0)
        )
        if until <= now:
            raise AppError("dismissal_end_passed", "Choose a time after now.", 422)
        if until - now > MAX_DISMISSAL:
            raise AppError("dismissal_too_long", "A dismissal can last up to 30 days.", 422)
        if dismissal_active(alert, now) and alert["dismissed_until"] == until:
            return None
        value = {"until": _wire_instant(until)}
        if target.get("reason"):
            value["reason"] = target["reason"]
        return Draft(
            target=target_of(alert),
            fields=_dismissal_rows(alert, now, until, target.get("reason")),
            expected_revision=str(alert["revision"]),
            payload={"kind": "set_dismissal", "value": value},
        )

    def inverse(self, item):
        return {"kind": "alert.end_dismissal", "args": {"alert_id": item["target"]["id"]}}

    def left(self, item):
        return {"until": item["payload"]["value"]["until"]}


@register
class EndDismissal(AlertOperation):
    kind = "alert.end_dismissal"
    icon = "dismiss"
    tool = "propose_alert_end_dismissal"
    description = "Prepare ending alert dismissals early. Nothing changes until the user approves."

    def offered(self, request):
        return bool(getattr(request.app.state.settings, "alert_dismissal_enabled", False))

    def title(self, conn, ctx, args, count):
        return f"End the dismissal of {self.count_text(count)}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        now = _now(conn)
        if not dismissal_active(alert, now):
            return None
        return Draft(
            target=target_of(alert),
            fields=[
                row(
                    "Dismissed until",
                    "text",
                    old=utc_text(alert["dismissed_until"]),
                    new="Not dismissed",
                )
            ],
            expected_revision=str(alert["revision"]),
            payload={"kind": "set_dismissal", "value": None},
            before={"until": _wire_instant(alert["dismissed_until"])},
        )

    def unchanged_note(self, count):
        return f"{self.count_text(count)} not dismissed now {_was(count)} left out."


def _edit_text(item, edit):
    if edit.text is None or edit.severity is not None:
        raise AppError("invalid_edit", "Only the note text can be edited here.", 422)
    try:
        text = _note(edit.text)
    except ValueError:
        raise AppError("invalid_edit", "A note needs some text.", 422) from None
    if len(text) > 10000:
        raise AppError("invalid_edit", "A note is at most 10,000 characters.", 422)
    item["payload"]["text"] = text
    return text


@register
class NoteAdd(AlertOperation):
    kind = "alert.note_add"
    icon = "note"
    tool = "propose_alert_note_add"
    description = "Prepare adding the same note to alerts. Nothing changes until the user approves."
    Args = NoteAddArgs
    editable = "text"

    def targets(self, args):
        return [{"alert_id": alert_id, "text": args.text} for alert_id in args.alert_ids]

    def title(self, conn, ctx, args, count):
        return f"Add a note to {self.count_text(count)}"

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        return Draft(
            target=target_of(alert),
            fields=[row("Note", "note", text=target["text"])],
            expected_revision=str(alert["revision"]),
            payload={"text": target["text"]},
            editable="text",
        )

    def execute(self, request, ctx, item):
        from keep.alerts.routes import create_note
        from keep.models import NoteCommand

        create_note(
            ctx.tenant_id,
            item["target"]["id"],
            NoteCommand(
                command_id=item["command_id"],
                expected_revision=item["expected_revision"],
                text=item["payload"]["text"],
            ),
            request,
        )

    def edit(self, item, edit):
        text = _edit_text(item, edit)
        item["fields"] = [row("Note", "note", text=text)]


@register
class NoteEdit(AlertOperation):
    kind = "alert.note_edit"
    icon = "note"
    tool = "propose_alert_note_edit"
    description = (
        "Prepare editing a note the user wrote on an alert. Nothing changes until the user "
        "approves."
    )
    Args = NoteEditArgs
    editable = "text"
    noun = ("note", "notes")

    def targets(self, args):
        return [{"alert_id": args.alert_id, "note_id": args.note_id, "text": args.text}]

    def title(self, conn, ctx, args, count):
        return "Edit your note"

    def _stored(self, conn, ctx, alert_id, note_id):
        note = conn.execute(
            "SELECT * FROM alert_notes WHERE tenant_id=%s AND alert_id=%s AND id=%s",
            (ctx.tenant_id, alert_id, note_id),
        ).fetchone()
        if note is None or note["deleted"]:
            raise AppError("not_found", "Note unavailable.", 404)
        return note

    def preview(self, conn, ctx, target):
        alert = _alert(conn, ctx, target["alert_id"])
        note = self._stored(conn, ctx, target["alert_id"], target["note_id"])
        if not ctx.is_you(note["actor_id"]):
            raise AppError("forbidden", "The assistant edits only notes you wrote.", 403)
        if note["text"] == target["text"]:
            return None
        return Draft(
            target=target_of(alert),
            fields=[row("Note", "text_diff", diff=word_diff(note["text"], target["text"]))],
            expected_revision=str(alert["revision"]),
            payload={"note_id": target["note_id"], "text": target["text"]},
            before={"text": note["text"]},
            editable="text",
        )

    def execute(self, request, ctx, item):
        from keep.alerts.routes import edit_note
        from keep.models import NoteCommand

        edit_note(
            ctx.tenant_id,
            item["target"]["id"],
            item["payload"]["note_id"],
            NoteCommand(
                command_id=item["command_id"],
                expected_revision=item["expected_revision"],
                text=item["payload"]["text"],
            ),
            request,
        )

    def edit(self, item, edit):
        text = _edit_text(item, edit)
        item["fields"] = [row("Note", "text_diff", diff=word_diff(item["before"]["text"], text))]

    def unchanged_note(self, count):
        return f"{count} note{'s' if count != 1 else ''} already reading that way {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "alert.note_edit",
            "args": {
                "alert_id": item["target"]["id"],
                "note_id": item["payload"]["note_id"],
                "text": item["before"]["text"],
            },
        }


def _was(count):
    return "was" if count == 1 else "were"
