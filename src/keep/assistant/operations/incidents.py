"""The twelve incident operations (REV-79, assistant 3 and 7).

Each item runs one incident command by calling its route handler with the approval
request. Previews read the incident row whose ``revision`` becomes the item's expected
revision (Move: both incidents' revisions), so the old values shown are the ones that
revision guards.

Link, unlink and move change one incident's membership with one command, all or
nothing, as the incident page does (incident operations 6). Each is one item per
command, its ``Alerts`` row listing the alerts: one item per alert cannot work, since
every applied link advances the incident revision the next item would expect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Annotated, Literal
from urllib.parse import unquote, urlsplit

from pydantic import Field, PrivateAttr, field_validator, model_validator

from keep.access import assignee
from keep.alerts.state import retained, with_current_assignee
from keep.incidents.models import IncidentCreate
from keep.incidents.state import get_incident
from keep.incidents.tickets import link_allowed, valid_link, valid_number
from keep.shared.errors import AppError

from keep.assistant.operations import (
    REASONS,
    Draft,
    Operation,
    ToolArgs,
    ago,
    person,
    register,
    row,
    utc_text,
    uuid_text,
    word_diff,
)
from keep.assistant.operations.alerts import ALERT_IDS, _edit_text, _note, target_of as alert_target

SEVERITIES = ("critical", "high", "medium", "low")
Severity = Literal["critical", "high", "medium", "low"]
IncidentIds = Annotated[list[str], Field(min_length=1, max_length=100)]
AlertIds = Annotated[list[str], Field(min_length=1, max_length=100)]
Title = Annotated[str, Field(min_length=1, max_length=200)]
Description = Annotated[str, Field(max_length=10000)]
NoteText = Annotated[str, Field(min_length=1, max_length=10000)]

CONTEXT_CONFLICT = "Its correlation rule already has another active incident for the same group."
for _code, _reason in {
    "severity_required": "Choose a severity on the card before approving.",
    "context_conflict": CONTEXT_CONFLICT,
}.items():
    REASONS.setdefault(_code, _reason)

# The kind that sets each status, for Undo (assistant 7).
STATUS_KINDS = {
    "open": "incident.reopen",
    "investigating": "incident.investigate",
    "resolved": "incident.resolve",
}


def _ids(values):
    unique = []
    for value in values:
        uuid_text(value)
        if value not in unique:
            unique.append(value)
    return unique


def _optional_uuid(value):
    return uuid_text(value) if value is not None else None


_valid_title = IncidentCreate.valid_title.__func__


# Tool arguments -------------------------------------------------------------------


class Replies(ToolArgs):
    # Reply buttons found while titling the card (``title`` runs before ``actions``).
    _replies: list | None = PrivateAttr(default=None)


class Incidents(Replies):
    incident_ids: IncidentIds = Field(description="IDs of incidents a tool returned in this chat.")
    _incidents = field_validator("incident_ids")(_ids)


class CreateArgs(ToolArgs):
    title: Title = Field(description="A single-line title of 1 to 200 characters.")
    description: Description = Field(default="", description="Optional plain-text description.")
    severity: Severity | None = Field(
        default=None,
        description=(
            "critical, high, medium or low, only when the user said it. Otherwise leave it "
            "out: the user chooses it on the card. It can't be changed later."
        ),
    )
    alert_ids: Annotated[list[str], Field(max_length=100)] = Field(
        default_factory=list,
        description=(
            "Up to 100 alerts to link: IDs a tool returned, "
            'or ["selected"] for all the alerts the user selected.'
        ),
    )
    _title = field_validator("title")(_valid_title)
    _alerts = field_validator("alert_ids")(_ids)


class EditArgs(ToolArgs):
    incident_id: str
    title: Title | None = Field(default=None, description="The new title, or leave it out.")
    description: Description | None = Field(
        default=None, description="The whole new description, or leave it out."
    )
    _incident = field_validator("incident_id")(uuid_text)

    @field_validator("title")
    @classmethod
    def single_line(cls, value):
        return _valid_title(cls, value) if value is not None else None

    @model_validator(mode="after")
    def something(self):
        if self.title is None and self.description is None:
            raise ValueError("Give a title, a description or both")
        return self


class AssignArgs(Incidents):
    assignee_id: str | None = Field(
        description=(
            "The person's ID (the user's own ID or one find_people returned), or null to "
            "remove the owner."
        )
    )
    _assignee = field_validator("assignee_id")(_optional_uuid)


class LinkArgs(Replies):
    incident_id: str = Field(description="The incident the alerts join.")
    alert_ids: AlertIds = Field(description=ALERT_IDS)
    _incident = field_validator("incident_id")(uuid_text)
    _alerts = field_validator("alert_ids")(_ids)


class MoveArgs(ToolArgs):
    source_id: str = Field(description="The incident the alerts are in now.")
    destination_id: str = Field(description="The incident they move to.")
    alert_ids: AlertIds = Field(description=ALERT_IDS)
    _incidents = field_validator("source_id", "destination_id")(uuid_text)
    _alerts = field_validator("alert_ids")(_ids)

    @model_validator(mode="after")
    def two_incidents(self):
        if self.source_id == self.destination_id:
            raise ValueError("Choose a different destination")
        return self


class NoteAddArgs(Incidents):
    text: NoteText
    _text = field_validator("text")(_note)


class NoteEditArgs(ToolArgs):
    incident_id: str
    note_id: str = Field(description="A note the user wrote, from get_incident.")
    text: NoteText
    _incident = field_validator("incident_id", "note_id")(uuid_text)
    _text = field_validator("text")(_note)


class TicketArgs(ToolArgs):
    incident_id: str
    url: str | None = Field(
        default=None, description="The ticket link the user pasted, in the company ServiceNow."
    )
    number: str | None = Field(
        default=None, description="The ticket number the user gave, like INC0041235."
    )
    unlink: bool = Field(default=False, description="True to remove the incident's ticket.")
    _incident = field_validator("incident_id")(uuid_text)

    @field_validator("url")
    @classmethod
    def link(cls, value):
        return valid_link(value.strip()) if value is not None else None

    @field_validator("number")
    @classmethod
    def ticket_number(cls, value):
        return valid_number(value) if value is not None else None

    @model_validator(mode="after")
    def one_change(self):
        given = self.url is not None or self.number is not None
        if self.unlink == given:
            raise ValueError("Give a link or number to link, or unlink alone")
        return self


# Shared reads and rows ------------------------------------------------------------


def target_of(incident):
    return {
        "type": "incident",
        "id": str(incident["id"]),
        "title": incident["title"],
        "severity": incident["severity"],
    }


def ref(incident):
    return {"id": str(incident["id"]), "title": incident["title"]}


def quoted(text):
    return f"“{text}”"


def plural(count, word, words=None):
    return f"{count} {word if count == 1 else words or word + 's'}"


def _was(count):
    return "was" if count == 1 else "were"


def _incident(conn, ctx, incident_id):
    return get_incident(conn, ctx.tenant_id, incident_id)


def _now(conn):
    return conn.execute("SELECT clock_timestamp() AS now").fetchone()["now"]


def _alert(conn, ctx, alert_id):
    """The retained alert, or None when it is unavailable to this user."""
    try:
        return retained(conn, ctx.tenant_id, alert_id)
    except AppError as error:
        if error.status == 404:
            return None
        raise


def _owner(conn, ctx, alert_id):
    return conn.execute(
        """SELECT o.incident_id,i.title FROM alert_active_ownership o
        JOIN incidents i ON i.tenant_id=o.tenant_id AND i.id=o.incident_id
        WHERE o.tenant_id=%s AND o.alert_id=%s""",
        (ctx.tenant_id, alert_id),
    ).fetchone()


def _linked(conn, ctx, incident_id, alert_id):
    return (
        conn.execute(
            """SELECT 1 FROM incident_alert_links WHERE tenant_id=%s AND incident_id=%s
            AND alert_id=%s AND unlinked_at IS NULL""",
            (ctx.tenant_id, incident_id, alert_id),
        ).fetchone()
        is not None
    )


def alert_title(alert):
    return alert_target(alert)["title"]


def unique_titles(titles):
    """Titles in order, a repeated one numbered so every chip is distinct."""
    seen, result = {}, []
    for title in titles:
        seen[title] = seen.get(title, 0) + 1
        result.append(title if seen[title] == 1 else f"{title} ({seen[title]})")
    return result


@dataclass
class Membership:
    """Named alerts sorted for one membership command."""

    change: list = field(default_factory=list)  # alert rows the command changes
    same: list = field(default_factory=list)  # alert rows already as asked
    elsewhere: list = field(default_factory=list)  # (alert row, owner row or None)
    missing: int = 0  # unavailable alerts

    @property
    def ids(self):
        return [str(alert["id"]) for alert in self.change]


def for_link(conn, ctx, incident_id, alert_ids):
    """Link (or create with) these alerts: an alert another active incident owns stays out."""
    plan = Membership()
    for alert_id in alert_ids:
        alert = _alert(conn, ctx, alert_id)
        if alert is None:
            plan.missing += 1
            continue
        owner = _owner(conn, ctx, alert_id)
        if owner and (incident_id is None or str(owner["incident_id"]) != incident_id):
            plan.elsewhere.append((alert, owner))
        elif incident_id and (owner or _linked(conn, ctx, incident_id, alert_id)):
            plan.same.append(alert)
        else:
            plan.change.append(alert)
    return plan


def for_unlink(conn, ctx, incident_id, alert_ids):
    plan = Membership()
    for alert_id in alert_ids:
        alert = _alert(conn, ctx, alert_id)
        if alert is None:
            plan.missing += 1
        elif _linked(conn, ctx, incident_id, alert_id):
            plan.change.append(alert)
        else:
            plan.same.append(alert)
    return plan


def for_move(conn, ctx, source_id, destination_id, alert_ids):
    plan = Membership()
    for alert_id in alert_ids:
        alert = _alert(conn, ctx, alert_id)
        if alert is None:
            plan.missing += 1
            continue
        owner = _owner(conn, ctx, alert_id)
        held_by = str(owner["incident_id"]) if owner else None
        if held_by == source_id:
            plan.change.append(alert)
        elif held_by == destination_id:
            plan.same.append(alert)
        else:
            plan.elsewhere.append((alert, owner))
    return plan


def alerts_text(items):
    """How many alerts the one item of a membership change (or a new incident) holds."""
    return plural(len(items[0]["payload"]["alert_ids"]), "alert")


def alerts_row(alerts, key):
    value = {"added": [], "removed": [], "kept": []}
    value[key] = unique_titles(alert_title(alert) for alert in alerts)
    return row("Alerts", "chips", new=value)


def elsewhere_text(elsewhere):
    """'"A" is already in "X"' for each alert another active incident owns."""
    parts = [
        f"{quoted(alert_title(alert))} is already in {quoted(owner['title'])}"
        for alert, owner in elsewhere
    ]
    them = "it" if len(elsewhere) == 1 else "them"
    return "Left out: " + "; ".join(parts) + f". Ask me to move {them}."


def missing_row(count):
    return row(
        "Left out",
        "warning",
        text=f"{plural(count, 'alert')} you named {'is' if count == 1 else 'are'} not "
        f"available and {_was(count)} left out.",
    )


def unchanged_titles(alerts, suffix):
    return [f"{title} ({suffix})" for title in unique_titles(alert_title(a) for a in alerts)]


def _activity_latest(conn, ctx, incident_ids):
    return conn.execute(
        """SELECT a.incident_id,a.actor_id,p.display_name AS name,a.recorded_at
        FROM incident_activity a LEFT JOIN principals p ON p.id=a.actor_id
        WHERE a.tenant_id=%s AND a.incident_id = ANY(%s::uuid[])
        ORDER BY a.recorded_at DESC LIMIT 1""",
        (ctx.tenant_id, list(incident_ids)),
    ).fetchone()


def conflict_reason(latest, owner, seconds, decision="approved"):
    """Who changed the incident and when, for a revision conflict (assistant 6)."""
    when = ago(seconds)
    who = latest["name"] if latest["actor_id"] is not None else None
    if who and owner is not None and str(latest["actor_id"]) == str(owner):
        return f"{who} took it {when} before you {decision}."
    if who:
        return f"{who} changed it {when} before you {decision}."
    return f"The incident changed {when} before you {decision}."


class IncidentOperation(Operation):
    target_type = "incident"
    noun = ("incident", "incidents")
    Args = Incidents

    def targets(self, args):
        return [{"incident_id": incident_id} for incident_id in args.incident_ids]

    def actions(self, args):
        return getattr(args, "_replies", None) or None

    def guarded(self, item):
        """Incidents whose revisions the item's command checks."""
        return [item["target"]["id"]]

    def conflict(self, conn, ctx, item):
        latest = _activity_latest(conn, ctx, self.guarded(item))
        incident = _incident(
            conn, ctx, str(latest["incident_id"]) if latest else item["target"]["id"]
        )
        owner = with_current_assignee(conn, incident)["assignee_id"]
        now = [
            row("Status", "incident_status", new=incident["status"]),
            row("Owner", "person", new=person(conn, ctx, owner)),
        ]
        if latest is None:
            return "The incident changed after the preview was prepared.", now
        seconds = (_now(conn) - latest["recorded_at"]).total_seconds()
        return conflict_reason(latest, owner, seconds, ctx.decision), now

    @staticmethod
    def counted(count, one, many):
        return one if count == 1 else many.format(count=count)


# Create and edit ------------------------------------------------------------------


def create_rows(title, severity, description, plan):
    rows = [row("Title", "text", new=title)]
    if severity:
        rows.append(row("Severity", "severity", new=severity))
    rows.append(row("Status", "incident_status", new="open"))
    if description:
        rows.append(row("Description", "text", new=description))
    if plan.change:
        rows.append(alerts_row(plan.change, "added"))
    if plan.elsewhere:
        rows.append(row("Left out", "warning", text=elsewhere_text(plan.elsewhere)))
    if plan.missing:
        rows.append(missing_row(plan.missing))
    return rows


@register
class Create(IncidentOperation):
    kind = "incident.create"
    icon = "incident"
    tool = "propose_incident_create"
    description = (
        "Prepare creating an incident with a title, an optional description, its severity "
        "and up to 100 alerts. Give the severity only when the user said it; otherwise the "
        "user chooses it on the card. Nothing changes until the user approves."
    )
    Args = CreateArgs
    editable = "severity"

    def targets(self, args):
        return [
            {
                "title": args.title,
                "description": args.description,
                "severity": args.severity,
                "alert_ids": args.alert_ids,
            }
        ]

    def title(self, conn, ctx, args, count):
        return "New incident"

    def contents(self, items):
        return f"{super().contents(items)} with {alerts_text(items)}"

    def preview(self, conn, ctx, target):
        plan = for_link(conn, ctx, None, target["alert_ids"])
        severity = target.get("severity")
        draft_target = {"type": "incident", "title": target["title"]}
        if severity:
            draft_target["severity"] = severity
        return Draft(
            target=draft_target,
            fields=create_rows(target["title"], severity, target["description"], plan),
            expected_revision=None,
            payload={
                "title": target["title"],
                "description": target["description"],
                "severity": severity,
                "alert_ids": plan.ids,
            },
            # Severity is never defaulted (incident operations 1): unstated, the user
            # chooses it on the card.
            editable=None if severity else "severity",
        )

    def edit(self, item, edit):
        if edit.text is not None or edit.severity not in SEVERITIES:
            raise AppError("invalid_edit", "Choose critical, high, medium or low.", 422)
        item["payload"]["severity"] = edit.severity
        item["target"]["severity"] = edit.severity
        fields = [entry for entry in item["fields"] if entry["kind"] != "severity"]
        fields.insert(1, row("Severity", "severity", new=edit.severity))
        item["fields"] = fields

    def execute(self, request, ctx, item):
        from keep.incidents.routes import create

        if item["payload"].get("severity") not in SEVERITIES:
            raise AppError("severity_required", "Choose a severity before approving.", 422)
        create(
            ctx.tenant_id,
            IncidentCreate.model_validate({"command_id": item["command_id"], **item["payload"]}),
            request,
        )


def content_rows(before, after):
    """text_diff rows for the fields that change, and the names of those that do not."""
    rows, unchanged = [], []
    for label, key in (("Title", "title"), ("Description", "description")):
        if before[key] != after[key]:
            rows.append(row(label, "text_diff", diff=word_diff(before[key], after[key])))
        else:
            unchanged.append(label)
    return rows, unchanged


@register
class Edit(IncidentOperation):
    kind = "incident.edit"
    icon = "incident"
    tool = "propose_incident_edit"
    description = (
        "Prepare changing an incident's title, description or both (severity can't change). "
        "Nothing changes until the user approves."
    )
    Args = EditArgs

    def targets(self, args):
        return [
            {
                "incident_id": args.incident_id,
                "title": args.title,
                "description": args.description,
            }
        ]

    def title(self, conn, ctx, args, count):
        return "Edit incident"

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        before = {"title": incident["title"], "description": incident["description"]}
        after = {
            key: before[key] if target.get(key) is None else target[key]
            for key in ("title", "description")
        }
        rows, unchanged = content_rows(before, after)
        if not rows:
            return None
        return Draft(
            target=target_of(incident),
            fields=rows,
            expected_revision=str(incident["revision"]),
            payload=after,
            before=before,
            unchanged_fields=unchanged,
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentContent
        from keep.incidents.routes import content

        body = IncidentContent.model_validate(
            {
                "command_id": item["command_id"],
                "expected_revision": item["expected_revision"],
                **item["payload"],
            }
        )
        content(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return f"{plural(count, 'incident')} already reading that way {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "incident.edit",
            "args": {"incident_id": item["target"]["id"], **item["before"]},
        }


# Assignment and status ------------------------------------------------------------


@register
class Assign(IncidentOperation):
    kind = "incident.assign"
    icon = "assign"
    tool = "propose_incident_assign"
    description = (
        "Prepare assigning incidents to a person (an eligible assignee), or removing their "
        "owner with assignee_id null. Their alerts keep their own owners. Nothing changes "
        "until the user approves."
    )
    Args = AssignArgs

    def targets(self, args):
        return [{"incident_id": i, "assignee_id": args.assignee_id} for i in args.incident_ids]

    def title(self, conn, ctx, args, count):
        verb = "Assign" if args.assignee_id else "Unassign"
        return self.counted(count, f"{verb} incident", f"{verb} {{count}} incidents")

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        wanted = target.get("assignee_id")
        assignee(conn, ctx.tenant_id, wanted)
        stored = str(incident["assignee_id"]) if incident["assignee_id"] else None
        if stored == wanted:
            return None
        shown = with_current_assignee(conn, incident)["assignee_id"]
        return Draft(
            target=target_of(incident),
            fields=[
                row(
                    "Owner",
                    "person",
                    old=person(conn, ctx, shown),
                    new=person(conn, ctx, wanted),
                )
            ],
            expected_revision=str(incident["revision"]),
            payload={"assignee_id": wanted},
            before={"assignee_id": stored},
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentAssignment
        from keep.incidents.routes import assignment

        body = IncidentAssignment(
            command_id=item["command_id"],
            expected_revision=item["expected_revision"],
            assignee_id=item["payload"]["assignee_id"],
        )
        assignment(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return f"{plural(count, 'incident')} already assigned that way {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "incident.assign",
            "args": {
                "incident_id": item["target"]["id"],
                "assignee_id": item["before"].get("assignee_id"),
            },
        }


def _alert_counts(conn, ctx, incident_id):
    """Retained linked alerts of an incident: (total, not resolved)."""
    found = conn.execute(
        """SELECT count(*) AS total,count(*) FILTER (WHERE a.status<>'resolved') AS firing
        FROM incident_alert_links l
        JOIN alert_identities ai ON ai.tenant_id=l.tenant_id AND ai.id=l.alert_id
          AND ai.retired_at IS NULL
        JOIN alerts a ON a.tenant_id=ai.tenant_id AND a.id=ai.id
        WHERE l.tenant_id=%s AND l.incident_id=%s AND l.unlinked_at IS NULL""",
        (ctx.tenant_id, incident_id),
    ).fetchone()
    return found["total"], found["firing"]


def _resolved_by(conn, ctx, incident):
    """'<time> by <who>' for the incident's latest resolution."""
    when = utc_text(incident["resolved_at"])
    latest = conn.execute(
        """SELECT a.kind,a.actor_id,p.display_name AS name FROM incident_activity a
        LEFT JOIN principals p ON p.id=a.actor_id
        WHERE a.tenant_id=%s AND a.incident_id=%s AND (a.kind='alerts-resolved'
          OR (a.kind='status' AND a.evidence->>'status'='resolved'))
        ORDER BY a.recorded_at DESC LIMIT 1""",
        (ctx.tenant_id, incident["id"]),
    ).fetchone()
    if when is None or latest is None:
        return when
    if latest["kind"] == "alerts-resolved":
        return f"{when}, when all its alerts resolved"
    if latest["actor_id"] is not None and latest["name"]:
        return f"{when} by {latest['name']}"
    return when


def reopen_check(conn, ctx, incident):
    """Refuse a reopening the command would refuse: ownership or rule-group conflicts."""
    if incident["context_id"] is not None:
        context = conn.execute(
            "SELECT active_incident_id FROM correlation_contexts WHERE tenant_id=%s AND id=%s",
            (ctx.tenant_id, incident["context_id"]),
        ).fetchone()
        if context is None or context["active_incident_id"] not in (None, incident["id"]):
            raise AppError("context_conflict", CONTEXT_CONFLICT, 409)
    taken = conn.execute(
        """SELECT l.alert_id,i.title FROM incident_alert_links l
        JOIN alert_identities ai ON ai.tenant_id=l.tenant_id AND ai.id=l.alert_id
          AND ai.retired_at IS NULL
        JOIN alert_active_ownership o ON o.tenant_id=l.tenant_id AND o.alert_id=l.alert_id
        JOIN incidents i ON i.tenant_id=o.tenant_id AND i.id=o.incident_id
        WHERE l.tenant_id=%s AND l.incident_id=%s AND l.unlinked_at IS NULL
          AND o.incident_id<>%s ORDER BY l.alert_id""",
        (ctx.tenant_id, incident["id"], incident["id"]),
    ).fetchall()
    if taken:
        alert = _alert(conn, ctx, taken[0]["alert_id"])
        name = quoted(alert_title(alert)) if alert else "One of its alerts"
        if len(taken) == 1:
            where = f"is now in {quoted(taken[0]['title'])}"
        else:
            where = f"and {plural(len(taken) - 1, 'other alert')} are now in other active incidents"
        raise AppError("ownership_conflict", f"Reopening is blocked: {name} {where}.", 409)


def status_rows(conn, ctx, incident, status):
    rows = [row("Status", "incident_status", old=incident["status"], new=status)]
    if incident["status"] == "resolved":
        reopen_check(conn, ctx, incident)
        resolved = _resolved_by(conn, ctx, incident)
        if resolved:
            rows.append(row("Resolved", "text", new=resolved))
        rows.append(row("Cycle", "text", new="Reopening starts a new cycle"))
    if status == "resolved":
        total, firing = _alert_counts(conn, ctx, incident["id"])
        if firing:
            # Resolving an incident leaves its alerts' statuses as they are.
            rows.append(row("Alerts", "text", new=f"{firing} of {total} still firing"))
    return rows


class StatusOperation(IncidentOperation):
    status = ""
    unchanged_word = ""

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        if incident["status"] == self.status:
            return None
        return Draft(
            target=target_of(incident),
            fields=status_rows(conn, ctx, incident, self.status),
            expected_revision=str(incident["revision"]),
            payload={"status": self.status},
            before={"status": incident["status"]},
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentStatus
        from keep.incidents.routes import status

        body = IncidentStatus(
            command_id=item["command_id"],
            expected_revision=item["expected_revision"],
            status=item["payload"]["status"],
        )
        status(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return f"{plural(count, 'incident')} already {self.unchanged_word} {_was(count)} left out."

    def inverse(self, item):
        previous = item["before"]["status"]
        return {"kind": STATUS_KINDS[previous], "args": {"incident_id": item["target"]["id"]}}


@register
class Investigate(StatusOperation):
    kind = "incident.investigate"
    icon = "incident"
    tool = "propose_incident_investigate"
    description = (
        "Prepare marking incidents as being investigated. Nothing changes until the user approves."
    )
    status = "investigating"
    unchanged_word = "investigating"

    def title(self, conn, ctx, args, count):
        return self.counted(
            count, "Change incident status", "Change the status of {count} incidents"
        )


@register
class Resolve(StatusOperation):
    kind = "incident.resolve"
    icon = "resolve"
    tool = "propose_incident_resolve"
    description = (
        "Prepare resolving incidents. Their alerts are not resolved with them. Nothing "
        "changes until the user approves."
    )
    status = "resolved"
    unchanged_word = "resolved"

    def title(self, conn, ctx, args, count):
        args._replies = resolve_replies(conn, ctx, args.incident_ids)
        return self.counted(count, "Resolve incident", "Resolve {count} incidents")


def resolve_replies(conn, ctx, incident_ids):
    """'Also resolve the alerts' when an incident to resolve still has firing alerts."""
    names, firing = [], 0
    for incident_id in incident_ids:
        try:
            incident = _incident(conn, ctx, incident_id)
        except AppError:
            continue
        still = _alert_counts(conn, ctx, incident_id)[1] if incident["status"] != "resolved" else 0
        if still:
            names.append(quoted(incident["title"]))
            firing += still
    if not firing:
        return None
    return [
        {
            "kind": "reply",
            "label": "Also resolve the alert" if firing == 1 else "Also resolve the alerts",
            "text": f"Also resolve the alerts still firing in {', '.join(names)}.",
        }
    ]


@register
class Reopen(StatusOperation):
    kind = "incident.reopen"
    icon = "reopen"
    tool = "propose_incident_reopen"
    description = (
        "Prepare reopening resolved incidents: they become open and a new cycle starts. "
        "Nothing changes until the user approves."
    )
    status = "open"
    unchanged_word = "open"

    def title(self, conn, ctx, args, count):
        return self.counted(count, "Reopen incident", "Reopen {count} incidents")


# Membership -----------------------------------------------------------------------


def _active(incident, message="Reopen the incident before changing its alerts."):
    if incident["status"] == "resolved":
        raise AppError("incident_resolved", message, 409)


def alerts_title(verb, count):
    return f"{verb} {plural(count, 'alert')}"


@register
class LinkAlerts(IncidentOperation):
    kind = "incident.link_alerts"
    icon = "link"
    tool = "propose_incident_link_alerts"
    description = (
        "Prepare linking alerts to an active incident. Alerts already in another active "
        "incident are left out; use propose_incident_move_alerts for those. Nothing changes "
        "until the user approves."
    )
    Args = LinkArgs

    def targets(self, args):
        return [{"incident_id": args.incident_id, "alert_ids": args.alert_ids}]

    def title(self, conn, ctx, args, count):
        try:
            incident = _incident(conn, ctx, args.incident_id)
            plan = for_link(conn, ctx, args.incident_id, args.alert_ids)
        except AppError:
            return "Link alerts"
        if plan.elsewhere:
            names = ", ".join(quoted(alert_title(alert)) for alert, _ in plan.elsewhere)
            count_out = len(plan.elsewhere)
            args._replies = [
                {
                    "kind": "reply",
                    "label": "Move the other one too"
                    if count_out == 1
                    else f"Move the other {count_out} too",
                    "text": f"Move {names} into {quoted(incident['title'])} too.",
                }
            ]
        return alerts_title("Link", len(plan.change))

    def contents(self, items):
        return alerts_text(items)

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        _active(incident)
        plan = for_link(conn, ctx, target["incident_id"], target["alert_ids"])
        if not plan.change:
            if plan.elsewhere:
                raise AppError("ownership_conflict", elsewhere_text(plan.elsewhere), 409)
            if not plan.same:
                raise AppError("not_found", "Those alerts are not available.", 404)
            return None
        fields = [alerts_row(plan.change, "added")]
        if plan.elsewhere:
            fields.append(row("Left out", "warning", text=elsewhere_text(plan.elsewhere)))
        if plan.missing:
            fields.append(missing_row(plan.missing))
        return Draft(
            target=target_of(incident),
            fields=fields,
            expected_revision=str(incident["revision"]),
            payload={"alert_ids": plan.ids},
            unchanged_fields=unchanged_titles(plan.same, "already linked"),
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentLinks
        from keep.incidents.routes import link

        body = IncidentLinks(
            command_id=item["command_id"],
            expected_revision=item["expected_revision"],
            alert_ids=item["payload"]["alert_ids"],
        )
        link(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return "Those alerts are already linked to that incident."

    def inverse(self, item):
        return {
            "kind": "incident.unlink_alerts",
            "args": {
                "incident_id": item["target"]["id"],
                "alert_ids": item["payload"]["alert_ids"],
            },
        }


@register
class UnlinkAlerts(IncidentOperation):
    kind = "incident.unlink_alerts"
    icon = "link"
    tool = "propose_incident_unlink_alerts"
    description = (
        "Prepare unlinking alerts from an active incident. The link stays in both histories. "
        "Nothing changes until the user approves."
    )
    Args = LinkArgs

    def targets(self, args):
        return [{"incident_id": args.incident_id, "alert_ids": args.alert_ids}]

    def title(self, conn, ctx, args, count):
        try:
            plan = for_unlink(conn, ctx, args.incident_id, args.alert_ids)
        except AppError:
            return "Unlink alerts"
        return alerts_title("Unlink", len(plan.change))

    def contents(self, items):
        return alerts_text(items)

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        _active(incident)
        plan = for_unlink(conn, ctx, target["incident_id"], target["alert_ids"])
        if not plan.change:
            if not plan.same:
                raise AppError("not_found", "Those alerts are not available.", 404)
            return None
        fields = [alerts_row(plan.change, "removed")]
        if plan.missing:
            fields.append(missing_row(plan.missing))
        return Draft(
            target=target_of(incident),
            fields=fields,
            expected_revision=str(incident["revision"]),
            payload={"alert_ids": plan.ids},
            unchanged_fields=unchanged_titles(plan.same, "not linked"),
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentLinks
        from keep.incidents.routes import unlink

        body = IncidentLinks(
            command_id=item["command_id"],
            expected_revision=item["expected_revision"],
            alert_ids=item["payload"]["alert_ids"],
        )
        unlink(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return "Those alerts are not linked to that incident."

    def inverse(self, item):
        return {
            "kind": "incident.link_alerts",
            "args": {
                "incident_id": item["target"]["id"],
                "alert_ids": item["payload"]["alert_ids"],
            },
        }


def _links_left(conn, ctx, incident_id, leaving):
    found = conn.execute(
        """SELECT count(*) AS n FROM incident_alert_links WHERE tenant_id=%s AND incident_id=%s
        AND unlinked_at IS NULL AND NOT (alert_id = ANY(%s::uuid[]))""",
        (ctx.tenant_id, incident_id, leaving),
    ).fetchone()
    return found["n"]


def not_in_text(elsewhere, source):
    parts = [quoted(alert_title(alert)) for alert, _ in elsewhere]
    verb = "is" if len(parts) == 1 else "are"
    return f"Left out: {', '.join(parts)} {verb} not in {quoted(source['title'])}."


@register
class MoveAlerts(IncidentOperation):
    kind = "incident.move_alerts"
    icon = "link"
    tool = "propose_incident_move_alerts"
    description = (
        "Prepare moving alerts from one active incident to another in one step. Nothing "
        "changes until the user approves."
    )
    Args = MoveArgs

    def targets(self, args):
        return [
            {
                "source_id": args.source_id,
                "destination_id": args.destination_id,
                "alert_ids": args.alert_ids,
            }
        ]

    def title(self, conn, ctx, args, count):
        try:
            plan = for_move(conn, ctx, args.source_id, args.destination_id, args.alert_ids)
        except AppError:
            return "Move alerts"
        return alerts_title("Move", len(plan.change))

    def contents(self, items):
        return alerts_text(items)

    def guarded(self, item):
        return [item["payload"]["source_id"], item["target"]["id"]]

    def preview(self, conn, ctx, target):
        source_id, destination_id = target["source_id"], target["destination_id"]
        if source_id == destination_id:
            raise AppError("invalid_destination", "Choose a different destination.", 422)
        source = _incident(conn, ctx, source_id)
        destination = _incident(conn, ctx, destination_id)
        _active(source, "Both incidents must be active.")
        _active(destination, "Both incidents must be active.")
        plan = for_move(conn, ctx, source_id, destination_id, target["alert_ids"])
        if not plan.change:
            if plan.elsewhere:
                raise AppError("ownership_conflict", not_in_text(plan.elsewhere, source), 409)
            if not plan.same:
                raise AppError("not_found", "Those alerts are not available.", 404)
            return None
        fields = [row("From", "incident", new=ref(source)), alerts_row(plan.change, "added")]
        if plan.elsewhere:
            fields.append(row("Left out", "warning", text=not_in_text(plan.elsewhere, source)))
        if plan.missing:
            fields.append(missing_row(plan.missing))
        if not _links_left(conn, ctx, source_id, plan.ids):
            fields.append(
                row(
                    "Empty",
                    "warning",
                    text=f"{quoted(source['title'])} will have no alerts left. It stays open "
                    "until someone resolves it.",
                )
            )
        return Draft(
            target=target_of(destination),
            fields=fields,
            # The source's revision; the destination's travels in the payload.
            expected_revision=str(source["revision"]),
            payload={
                "source_id": source_id,
                "destination_id": destination_id,
                "destination_revision": str(destination["revision"]),
                "alert_ids": plan.ids,
            },
            unchanged_fields=unchanged_titles(plan.same, "already there"),
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentMove
        from keep.incidents.routes import move

        payload = item["payload"]
        body = IncidentMove(
            command_id=item["command_id"],
            source_id=payload["source_id"],
            destination_id=payload["destination_id"],
            source_revision=item["expected_revision"],
            destination_revision=payload["destination_revision"],
            alert_ids=payload["alert_ids"],
        )
        move(ctx.tenant_id, body, request)

    def unchanged_note(self, count):
        return "Those alerts are already in the destination incident."

    def inverse(self, item):
        payload = item["payload"]
        return {
            "kind": "incident.move_alerts",
            "args": {
                "source_id": payload["destination_id"],
                "destination_id": payload["source_id"],
                "alert_ids": payload["alert_ids"],
            },
        }


# Notes ----------------------------------------------------------------------------


@register
class NoteAdd(IncidentOperation):
    kind = "incident.note_add"
    icon = "note"
    tool = "propose_incident_note_add"
    description = (
        "Prepare adding the same note to incidents. Nothing changes until the user approves."
    )
    Args = NoteAddArgs
    editable = "text"

    def targets(self, args):
        return [{"incident_id": i, "text": args.text} for i in args.incident_ids]

    def title(self, conn, ctx, args, count):
        return self.counted(count, "Add a note", "Add a note to {count} incidents")

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        return Draft(
            target=target_of(incident),
            fields=[row("Note", "note", text=target["text"])],
            expected_revision=str(incident["revision"]),
            payload={"text": target["text"]},
            editable="text",
        )

    def execute(self, request, ctx, item):
        from keep.incidents.history import add_note
        from keep.models import NoteCommand

        add_note(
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
class NoteEdit(IncidentOperation):
    kind = "incident.note_edit"
    icon = "note"
    tool = "propose_incident_note_edit"
    description = (
        "Prepare editing a note the user wrote on an incident. Nothing changes until the user "
        "approves."
    )
    Args = NoteEditArgs
    editable = "text"
    noun = ("note", "notes")

    def targets(self, args):
        return [{"incident_id": args.incident_id, "note_id": args.note_id, "text": args.text}]

    def title(self, conn, ctx, args, count):
        return "Edit your note"

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        note = conn.execute(
            "SELECT * FROM incident_notes WHERE tenant_id=%s AND incident_id=%s AND id=%s",
            (ctx.tenant_id, target["incident_id"], target["note_id"]),
        ).fetchone()
        if note is None or note["deleted"]:
            raise AppError("not_found", "Note unavailable.", 404)
        if not ctx.is_you(note["actor_id"]):
            raise AppError("forbidden", "The assistant edits only notes you wrote.", 403)
        if note["text"] == target["text"]:
            return None
        return Draft(
            target=target_of(incident),
            fields=[row("Note", "text_diff", diff=word_diff(note["text"], target["text"]))],
            expected_revision=str(incident["revision"]),
            payload={"note_id": target["note_id"], "text": target["text"]},
            before={"text": note["text"]},
            editable="text",
        )

    def execute(self, request, ctx, item):
        from keep.incidents.history import edit_note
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
        return f"{plural(count, 'note')} already reading that way {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "incident.note_edit",
            "args": {
                "incident_id": item["target"]["id"],
                "note_id": item["payload"]["note_id"],
                "text": item["before"]["text"],
            },
        }


# ServiceNow ticket (REV-70) -------------------------------------------------------

NUMBER_IN_LINK = re.compile(r"(?:^|[^A-Za-z0-9_])number=([A-Za-z]{2,8}[0-9]{4,12})(?![A-Za-z0-9])")


def ticket_number_url(base_url, number):
    """The address the incident page's Link dialog stores for a bare number."""
    return f"{base_url}/nav_to.do?uri=task.do%3Fsysparm_query%3Dnumber%3D{number}"


def number_from_link(link):
    """The ticket number a link carries (``number=INC…``), as the Link dialog reads it."""
    text = link
    for _ in range(3):
        match = NUMBER_IN_LINK.search(text)
        if match:
            return match.group(1).upper()
        decoded = unquote(text)
        if decoded == text:
            return None
        text = decoded
    return None


def short_link(url, limit=60):
    shown = url.split("://", 1)[-1]
    if len(shown) <= limit:
        return shown
    return f"{urlsplit(url).netloc}/…{shown[-24:]}"


def ticket_label(url, number):
    return number or ("ServiceNow ticket" if url else "None")


def ticket_rows(before, after, *, from_number=False):
    rows = [
        row(
            "Ticket",
            "text",
            old=ticket_label(before["url"], before["number"]),
            new=ticket_label(after["url"], after["number"]),
        )
    ]
    if after["url"]:
        rows.append(row("Link", "text", new=short_link(after["url"])))
        rows.append(
            row(
                "Check",
                "test",
                text=f"The link opens {after['number']} in the company ServiceNow. I can't look "
                "tickets up, so check the number."
                if from_number
                else "The link points into the company ServiceNow, so Keep accepts it.",
            )
        )
    return rows


@register
class Ticket(IncidentOperation):
    kind = "incident.ticket"
    icon = "ticket"
    tool = "propose_incident_ticket"
    description = (
        "Prepare linking an incident to a ServiceNow ticket the user pasted (its link, its "
        "number or both), or unlinking its ticket. You can't look tickets up. Nothing changes "
        "until the user approves."
    )
    Args = TicketArgs

    def targets(self, args):
        return [
            {
                "incident_id": args.incident_id,
                "url": args.url,
                "number": args.number,
                "unlink": args.unlink,
            }
        ]

    def title(self, conn, ctx, args, count):
        if args.unlink:
            return "Unlink the ticket"
        try:
            incident = _incident(conn, ctx, args.incident_id)
        except AppError:
            return "Link a ticket"
        return "Change the ticket" if incident["ticket_url"] else "Link a ticket"

    def preview(self, conn, ctx, target):
        incident = _incident(conn, ctx, target["incident_id"])
        url, number, from_number = target.get("url"), target.get("number"), False
        if not target.get("unlink"):
            servicenow = getattr(ctx.request.app.state, "servicenow", None)
            if servicenow is None:
                raise AppError(
                    "servicenow_not_configured",
                    "ServiceNow tickets are not set up in this deployment.",
                    409,
                )
            if url is None:
                url, from_number = ticket_number_url(servicenow.base_url, number), True
            elif number is None:
                number = number_from_link(url)
            if not link_allowed(url, servicenow):
                raise AppError(
                    "ticket_url_invalid", f"Only links to {servicenow.base_url} can be saved.", 422
                )
        before = {"url": incident["ticket_url"], "number": incident["ticket_number"]}
        after = {"url": url, "number": number}
        if before == after:
            return None
        return Draft(
            target=target_of(incident),
            fields=ticket_rows(before, after, from_number=from_number),
            expected_revision=str(incident["revision"]),
            payload=after,
            before=before,
        )

    def execute(self, request, ctx, item):
        from keep.incidents.models import IncidentTicket
        from keep.incidents.routes import ticket

        body = IncidentTicket(
            command_id=item["command_id"],
            expected_revision=item["expected_revision"],
            url=item["payload"]["url"],
            number=item["payload"]["number"],
        )
        ticket(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return f"{plural(count, 'incident')} whose ticket would not change {_was(count)} left out."
