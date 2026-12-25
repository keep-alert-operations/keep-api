"""The eleven configuration operations (REV-79, assistant 3 and 7).

Maintenance windows, presets, dashboards and correlation rules. Each item runs the
existing command by calling its route handler with the approval request:

- Maintenance: ``POST /maintenance``, ``PATCH /maintenance/{id}`` and
  ``POST /maintenance/{id}/enable`` / ``disable``. The expected revision is the
  window's ``revision``; times show in the window's own timezone.
- Presets and dashboards: ``POST /presets``, ``PUT /presets/{id}``,
  ``POST /dashboards`` and ``PUT /dashboards/{id}``. The expected revision is the
  definition's ``revision``. A dashboard PUT replaces the whole definition, so every
  panel an item does not change is carried through exactly as stored in the row
  whose revision the item expects. The assistant adds and changes only Count,
  Incident count and Alert table panels; it never removes a panel and never changes
  or moves an HTML, image, ServiceNow or Grafana panel.
- Correlation rules: ``POST /correlation-rules`` through ``create_turned_off`` (the
  assistant creates rules turned off), ``PUT /correlation-rules/{id}`` and
  ``POST /correlation-rules/{id}/enable`` / ``disable``. An edit that resets evidence
  or changes grouping shows a warning row with the reason the rule would report,
  decided by the rule's own edit classifier (``edit_rule``).

"Matches N alerts now" rows use the Feed's count (the search projection). When it
can't count, the card has no such row; the proposal itself is unaffected.
"""

from __future__ import annotations

from datetime import datetime
import hashlib
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import Field, ValidationError, field_validator

from keep.cel import CELUnavailableError, CELValidationError
from keep.configuration.models import THRESHOLD_COLOR
from keep.maintenance.models import maintenance_name, reason_text
from keep.shared.errors import AppError

from keep.assistant.operations import (
    REASONS,
    Draft,
    Operation,
    ProposalRefused,
    ToolArgs,
    ago,
    register,
    row,
    uuid_text,
    word_diff,
)

for _code, _text in {
    "name_unavailable": "That name is already used here.",
    "invalid_cel": "The filter isn't valid CEL.",
    "invalid_definition": "The definition isn't valid.",
    "maintenance_start_locked": "The window has started, so its start and filter can't change.",
    "maintenance_ended": "The window has ended, so it can't be extended or turned on again.",
    "invalid_maintenance_end": "The end must be after the start and still in the future.",
    "maintenance_deleted": "The window was deleted.",
    "maintenance_capacity_exceeded": "This tenant has no room for more maintenance at those times.",
    "correlation_capacity_exceeded": "This tenant already has as many rules turned on as it may.",
    "correlation_cost_exceeded": "The rule's conditions are too costly to evaluate.",
    "no_room": "There is no room on the dashboard for that panel.",
    "panel_not_supported": "The assistant changes only Count, Incident count and Alert table panels.",
}.items():
    REASONS.setdefault(_code, _text)

Ids = Annotated[list[str], Field(min_length=1, max_length=100)]
Occurrence = Literal["first", "second"]
Severity = Literal["critical", "high", "medium", "low"]


def _ids(values):
    unique = []
    for value in values:
        uuid_text(value)
        if value not in unique:
            unique.append(value)
    return unique


def _optional_uuid(value):
    return None if value is None else uuid_text(value)


# Shared helpers -------------------------------------------------------------------


def _now(conn):
    return conn.execute("SELECT clock_timestamp() AS now").fetchone()["now"]


def plural(count, singular, plural_form=None):
    return f"{count} {singular if count == 1 else plural_form or singular + 's'}"


def _was(count):
    return "was" if count == 1 else "were"


def joined(names):
    """'A', 'A and B', 'A, B and C'."""
    names = list(names)
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def yes_no(value):
    return "Yes" if value else "No"


def quoted(name):
    return f"“{name}”"


def invalid(error: ValidationError):
    """A readable 422 from a definition model's first validation error."""
    first = error.errors()[0]
    message = str(first.get("msg") or "The definition isn't valid.")
    message = message.removeprefix("Value error, ")
    where = ".".join(str(part) for part in first.get("loc") or ())
    return AppError("invalid_definition", f"{where}: {message}" if where else message, 422)


def checked(model, data):
    try:
        return model.model_validate(data)
    except ValidationError as error:
        raise invalid(error) from None


def current_matches(ctx, cel):
    """How many current alerts the Feed counts for ``cel`` now; None when it can't.

    The count reads the search projection (``POST /alerts/counts``). Without a
    search service, or for a filter the Feed can't count, there is no number.
    """
    from keep.configuration.count_routes import QuickCountRequest, quick_counts

    try:
        body = QuickCountRequest.model_validate({"queries": [{"id": "matches", "cel": cel}]})
        data = quick_counts(ctx.tenant_id, body, ctx.request)["data"]
        return int(data["counts"]["matches"])
    except (AppError, CELValidationError, CELUnavailableError, ValidationError, KeyError):
        return None


def latest_change(conn, ctx, query, params, noun):
    """'<name> changed it 20 seconds before you approved.' from a history table."""
    latest = conn.execute(query, params).fetchone()
    if latest is None:
        return f"The {noun} changed after the preview was prepared."
    when = ago((_now(conn) - latest["recorded_at"]).total_seconds())
    who = "You" if ctx.is_you(latest["actor_id"]) else latest["actor_label"]
    if not who:
        return f"The {noun} changed {when} before you {ctx.decision}."
    return f"{who} changed it {when} before you {ctx.decision}."


# Field labels as the alert list and preset editor show them (keep-frontend
# lib/preset-choices.ts).
LABELS = {
    "severity": "Severity",
    "message": "Alert",
    "name": "Alert name",
    "status": "Lifecycle",
    "display_status": "Status",
    "application": "Application",
    "component": "Component",
    "object": "Object",
    "node_name": "Node",
    "site": "Site",
    "environment": "Environment",
    "operator": "Operator",
    "provider": "Provider",
    "alert_rule_url": "Alert rule",
    "timestamp": "Last received",
    "last_received_at": "Last received",
    "time_created": "Created",
    "first_received_at": "First received",
    "acknowledged": "Legacy acknowledgement",
    "assignee_id": "Assignee",
    "suppressed": "Suppressed",
    "impact": "Impact",
    "active_incident_id": "Incident",
    "opened_at": "Opened",
    "resolved_at": "Resolved",
}
TIME_FIELDS = {
    "timestamp",
    "last_received_at",
    "time_created",
    "first_received_at",
    "opened_at",
    "resolved_at",
}


def label(field):
    return LABELS.get(field) or field.replace("_", " ")


def sort_text(sort):
    """'Last received, newest first' or 'Severity, descending, then last received, …'."""
    parts = []
    for index, item in enumerate(sort or ()):
        name = label(item["field"])
        if item["field"] in TIME_FIELDS:
            order = "newest first" if item["direction"] == "desc" else "oldest first"
        else:
            order = "descending" if item["direction"] == "desc" else "ascending"
        parts.append(f"{name.lower() if index else name}, {order}")
    return ", then ".join(parts) or "Default order"


def grouping_text(value):
    if not value:
        return "No grouping"
    if isinstance(value, str):
        return label(value)
    return ", ".join(label(item) for item in value)


def column_chips(old, new):
    """Columns as chips: added, removed and kept, by their labels."""
    return {
        "added": [label(column) for column in new if column not in old],
        "removed": [label(column) for column in old if column not in new],
        "kept": [label(column) for column in new if column in old],
    }


def columns_rows(old, new):
    """A chips row for added/removed columns; a text row when only the order moves."""
    if old == new:
        return []
    if set(old) == set(new):
        return [
            row(
                "Columns",
                "text",
                old=", ".join(label(c) for c in old),
                new=", ".join(label(c) for c in new),
            )
        ]
    return [row("Columns", "chips", new=column_chips(old, new))]


def sound_text(noisy):
    return "Noisy: alarm while it has alerts" if noisy else "Off"


def cel_row(label_text, cel):
    """A new filter, shown as code."""
    return row(label_text, "cel_diff", diff=[{"op": "same", "text": cel}])


def matches_text(count, previous=None, *, current=False):
    """'3 alerts', '3 current alerts' or '5 current alerts (was 3)'."""
    alerts = plural(count, "current alert" if current else "alert")
    return alerts if previous is None else f"{alerts} (was {previous})"


# Maintenance windows ---------------------------------------------------------------


def when(at, timezone):
    """A window time in the window's own timezone: '2026-12-08 22:00 GMT'."""
    from keep.maintenance.timezones import zone

    local = at.astimezone(zone(timezone))
    return f"{local:%Y-%m-%d %H:%M} {local.tzname()}"


def local_endpoint(at, timezone):
    """(local, occurrence) that converts back to ``at`` in ``timezone``.

    The occurrence is given only when the local time occurs twice, as the
    maintenance schedule requires.
    """
    from keep.maintenance.timezones import ScheduleError, local_to_utc, zone

    local = at.astimezone(zone(timezone))
    text = local.replace(tzinfo=None).isoformat(timespec="seconds")
    try:
        local_to_utc(timezone, text)
    except ScheduleError as error:
        if error.code != "ambiguous_local_time":
            raise
        return text, "second" if local.fold else "first"
    return text, None


def _window(conn, ctx, window_id):
    from keep.maintenance import repository

    return repository.get_window(conn, ctx.tenant_id, window_id)


def _window_name(conn, ctx, window_id):
    try:
        return _window(conn, ctx, window_id)["name"]
    except AppError:
        return None


def window_target(window):
    return {"type": "maintenance", "id": str(window["id"]), "title": window["name"]}


def _maintenance_conflict(conn, ctx, item):
    return latest_change(
        conn,
        ctx,
        """SELECT actor_id,actor_label,recorded_at FROM maintenance_revisions
        WHERE tenant_id=%s AND window_id=%s ORDER BY revision DESC LIMIT 1""",
        (ctx.tenant_id, item["target"]["id"]),
        "window",
    )


def _schedule_conflict(conn, previous, definition, *, enabled=None):
    """The maintenance schedule's own rules: started, ended or end in the past."""
    from keep.maintenance import repository
    from keep.maintenance.temporal import MaintenanceConflict, change_window

    try:
        change_window(
            repository.state(previous),
            action_time=_now(conn),
            start=definition["start_at"],
            end=definition["end_at"],
            cel_digest=hashlib.sha256(definition["cel"].encode()).hexdigest(),
            enabled=enabled,
        )
    except MaintenanceConflict as error:
        message = REASONS.get(error.code, "The window can no longer be changed this way.")
        raise AppError(error.code, message, 409) from None


class WindowCreateArgs(ToolArgs):
    name: str = Field(max_length=200, description="The window's name.")
    reason: str = Field(default="", max_length=10000, description="Optional reason, plain text.")
    cel: str = Field(
        min_length=1,
        max_length=16384,
        description="Keep CEL filter of the alerts the window suppresses.",
    )
    timezone: str = Field(
        min_length=1,
        max_length=128,
        description=(
            "IANA time zone the times are in, such as Europe/London or UTC. Ask the user "
            "when it isn't clear; it is never assumed."
        ),
    )
    start_local: str = Field(description="Start as YYYY-MM-DDTHH:mm:ss in that time zone.")
    end_local: str = Field(description="End as YYYY-MM-DDTHH:mm:ss in that time zone.")
    start_occurrence: Occurrence | None = Field(
        default=None, description="Only when the start time occurs twice: first or second."
    )
    end_occurrence: Occurrence | None = Field(
        default=None, description="Only when the end time occurs twice: first or second."
    )
    _name = field_validator("name")(maintenance_name)
    _reason = field_validator("reason")(reason_text)


class WindowEditArgs(ToolArgs):
    window_id: str = Field(description="A maintenance window a tool returned in this chat.")
    name: str | None = Field(default=None, max_length=200)
    reason: str | None = Field(default=None, max_length=10000)
    cel: str | None = Field(default=None, min_length=1, max_length=16384)
    timezone: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="New IANA time zone; changed times are then in it.",
    )
    start_local: str | None = Field(default=None, description="New start, YYYY-MM-DDTHH:mm:ss.")
    start_occurrence: Occurrence | None = None
    end_local: str | None = Field(default=None, description="New end, YYYY-MM-DDTHH:mm:ss.")
    end_occurrence: Occurrence | None = None
    _id = field_validator("window_id")(uuid_text)
    _name = field_validator("name")(lambda v: v if v is None else maintenance_name(v))
    _reason = field_validator("reason")(lambda v: v if v is None else reason_text(v))


class WindowIdsArgs(ToolArgs):
    window_ids: Ids = Field(description="Maintenance windows a tool returned in this chat.")
    _unique = field_validator("window_ids")(_ids)


METADATA = ("name", "reason")
SCHEDULE = ("start_local", "start_occurrence", "end_local", "end_occurrence", "cel")


def window_edit_body(target):
    """The PATCH variant for an edit: metadata, timezone or schedule (maintenance 3)."""
    metadata = {key: target[key] for key in METADATA if target.get(key) is not None}
    schedule = {key: target[key] for key in SCHEDULE if target.get(key) is not None}
    timezone = target.get("timezone")
    if metadata and (schedule or timezone):
        raise ProposalRefused(
            "Change the name or reason in a separate change from the times, time zone or filter."
        )
    if metadata:
        return {"kind": "metadata", **metadata}
    if schedule:
        return {"kind": "schedule", **({"timezone": timezone} if timezone else {}), **schedule}
    if timezone:
        return {"kind": "timezone", "timezone": timezone}
    raise ProposalRefused("Say what to change: name, reason, filter, times or time zone.")


def minimal_edit(body, changed):
    """Only the parts of an edit that change something, in their PATCH variant."""
    if body["kind"] == "metadata":
        return {"kind": "metadata", **{k: body[k] for k in METADATA if k in changed and k in body}}
    if body["kind"] == "timezone":
        return body
    result = {"kind": "schedule"}
    if "timezone" in changed:
        result["timezone"] = body["timezone"]
    for key in ("start", "end"):
        if key + "_at" in changed and key + "_local" in body:
            result[key + "_local"] = body[key + "_local"]
            if body.get(key + "_occurrence"):
                result[key + "_occurrence"] = body[key + "_occurrence"]
    if "cel" in changed:
        result["cel"] = body["cel"]
    if set(result) <= {"kind", "timezone"}:
        return {"kind": "timezone", "timezone": body["timezone"]}
    return result


def edit_model(data):
    from pydantic import TypeAdapter

    from keep.maintenance.models import Edit

    try:
        return TypeAdapter(Edit).validate_python(data)
    except ValidationError as error:
        raise invalid(error) from None


WINDOW_FIELDS = ("name", "reason", "cel", "start_at", "end_at", "timezone")
WINDOW_WORDS = {
    "name": "name",
    "reason": "reason",
    "cel": "filter",
    "start_at": "start",
    "end_at": "end",
    "timezone": "time zone",
}


def window_rows(previous, definition, changed):
    old_zone, new_zone = previous["timezone"], definition["timezone"]
    rows = []
    if "name" in changed:
        rows.append(row("Name", "text", old=previous["name"], new=definition["name"]))
    if "reason" in changed:
        rows.append(
            row("Reason", "text_diff", diff=word_diff(previous["reason"], definition["reason"]))
        )
    if "cel" in changed:
        rows.append(row("Matches", "cel_diff", diff=word_diff(previous["cel"], definition["cel"])))
    for key, text in (("start_at", "Starts"), ("end_at", "Ends")):
        if key in changed:
            rows.append(
                row(
                    text,
                    "text",
                    old=when(previous[key], old_zone),
                    new=when(definition[key], new_zone),
                )
            )
    if "timezone" in changed:
        rows.append(row("Time zone", "text", old=old_zone, new=new_zone))
    return rows


def window_before(previous, changed):
    """The previous values an edit's Undo restores (times in the previous timezone)."""
    before = {key: previous[key] for key in ("name", "reason", "cel") if key in changed}
    if "timezone" in changed:
        before["timezone"] = previous["timezone"]
    for key in ("start", "end"):
        if key + "_at" in changed:
            local, occurrence = local_endpoint(previous[key + "_at"], previous["timezone"])
            before[key + "_local"] = local
            if occurrence:
                before[key + "_occurrence"] = occurrence
            if "timezone" not in before:
                before["timezone"] = previous["timezone"]
    return before


class MaintenanceOperation(Operation):
    target_type = "maintenance"
    noun = ("maintenance window", "maintenance windows")

    def conflict(self, conn, ctx, item):
        reason = _maintenance_conflict(conn, ctx, item)
        try:
            window = _window(conn, ctx, item["target"]["id"])
        except AppError:
            return reason, []
        return reason, [row("Turned on", "text", new=yes_no(window["enabled"]))]


@register
class MaintenanceCreate(MaintenanceOperation):
    kind = "maintenance.create"
    icon = "maintenance"
    tool = "propose_maintenance_create"
    description = (
        "Prepare a new maintenance window: alerts matching its CEL filter that start "
        "firing between its start and end are suppressed. Give the times in the window's "
        "time zone. The card shows how many current alerts the filter matches. Nothing "
        "changes until the user approves."
    )
    Args = WindowCreateArgs

    def targets(self, args):
        return [args.model_dump(mode="json")]

    def title(self, conn, ctx, args, count):
        return "New maintenance window"

    def preview(self, conn, ctx, target):
        from keep.maintenance import repository
        from keep.maintenance.models import Create
        from keep.maintenance.routes import compiled

        given = {key: value for key, value in target.items() if value is not None}
        body = checked(Create, {"command_id": str(uuid4()), **given})
        compiled(body.cel)
        definition = repository.candidate(body, _now(conn))
        zone_name = definition["timezone"]
        fields = [row("Name", "text", new=body.name)]
        if body.reason:
            fields.append(row("Reason", "text", new=body.reason))
        fields += [
            cel_row("Matches", body.cel),
            row("Starts", "text", new=when(definition["start_at"], zone_name)),
            row("Ends", "text", new=when(definition["end_at"], zone_name)),
            row("Time zone", "text", new=zone_name),
        ]
        count = current_matches(ctx, body.cel)
        if count is not None:
            fields.append(
                row(
                    "Test",
                    "test",
                    text=(
                        f"Tested: matches {matches_text(count, current=True)}. "
                        "Alerts already firing stay as they are; new ones during the window "
                        "are suppressed."
                    ),
                )
            )
        payload = body.model_dump(exclude={"command_id"}, exclude_none=True)
        return Draft(
            target={"type": "maintenance", "title": body.name},
            fields=fields,
            expected_revision=None,
            payload=payload,
        )

    def execute(self, request, ctx, item):
        from fastapi import Response

        from keep.maintenance.models import Create
        from keep.maintenance.routes import create

        body = Create.model_validate({"command_id": item["command_id"], **item["payload"]})
        create(ctx.tenant_id, body, request, Response())


@register
class MaintenanceEdit(MaintenanceOperation):
    kind = "maintenance.edit"
    icon = "maintenance"
    tool = "propose_maintenance_edit"
    description = (
        "Prepare changing a maintenance window: its name and reason, or its times, time "
        "zone and filter (not both kinds in one change). Times are in the window's time "
        "zone, or in the new one when it changes. Nothing changes until the user approves."
    )
    Args = WindowEditArgs

    def targets(self, args):
        target = args.model_dump(mode="json")
        window_edit_body(target)  # refuse mixed or empty edits before anything is read
        return [target]

    def title(self, conn, ctx, args, count):
        name = _window_name(conn, ctx, args.window_id)
        return f"Change {quoted(name)}" if name else "Change a maintenance window"

    def actions(self, args):
        return [
            {
                "kind": "open",
                "label": "Open window",
                "ref": {"type": "maintenance", "id": args.window_id},
            }
        ]

    def preview(self, conn, ctx, target):
        from keep.maintenance import repository
        from keep.maintenance.routes import compiled

        previous = _window(conn, ctx, target["window_id"])
        now = _now(conn)
        body = window_edit_body(target)
        command = {"command_id": str(uuid4()), "expected_revision": str(previous["revision"])}
        definition = repository.candidate(edit_model({**command, **body}), now, previous)
        changed = [key for key in WINDOW_FIELDS if definition[key] != previous[key]]
        if not changed:
            return None
        payload = minimal_edit(body, changed)
        definition = repository.candidate(edit_model({**command, **payload}), now, previous)
        if "cel" in changed:
            compiled(definition["cel"])
        _schedule_conflict(conn, previous, definition)
        fields = window_rows(previous, definition, changed)
        if "cel" in changed:
            count = current_matches(ctx, definition["cel"])
            if count is not None:
                was = current_matches(ctx, previous["cel"])
                fields.append(
                    row(
                        "Test",
                        "test",
                        text=f"Tested: now matches {matches_text(count, was, current=True)}.",
                    )
                )
        return Draft(
            target=window_target(previous),
            fields=fields,
            expected_revision=str(previous["revision"]),
            payload=payload,
            before=window_before(previous, changed),
            unchanged_fields=[WINDOW_WORDS[key] for key in WINDOW_FIELDS if key not in changed],
        )

    def execute(self, request, ctx, item):
        from fastapi import Response

        from keep.maintenance.routes import update

        body = edit_model(
            {
                "command_id": item["command_id"],
                "expected_revision": item["expected_revision"],
                **item["payload"],
            }
        )
        update(ctx.tenant_id, item["target"]["id"], body, request, Response())

    def unchanged_note(self, count):
        return f"{plural(count, 'window')} already set that way {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "maintenance.edit",
            "args": {"window_id": item["target"]["id"], **item["before"]},
        }

    def left(self, item):
        # Times as ``window_before`` writes them, whole seconds included.
        return {
            key: datetime.fromisoformat(value).isoformat(timespec="seconds")
            if key in ("start_local", "end_local")
            else value
            for key, value in item["payload"].items()
        }


class WindowToggle(MaintenanceOperation):
    on = True
    Args = WindowIdsArgs

    def targets(self, args):
        return [{"window_id": window_id} for window_id in args.window_ids]

    def title(self, conn, ctx, args, count):
        verb = "Turn on" if self.on else "Turn off"
        if count == 1:
            name = _window_name(conn, ctx, args.window_ids[0])
            return f"{verb} {quoted(name)}" if name else f"{verb} a maintenance window"
        return f"{verb} {plural(count, 'maintenance window')}"

    def preview(self, conn, ctx, target):
        window = _window(conn, ctx, target["window_id"])
        if window["enabled"] == self.on:
            return None
        _schedule_conflict(conn, window, window, enabled=self.on)
        return Draft(
            target=window_target(window),
            fields=[row("Turned on", "text", old=yes_no(not self.on), new=yes_no(self.on))],
            expected_revision=str(window["revision"]),
            payload={},
        )

    def execute(self, request, ctx, item):
        from keep.maintenance.routes import disable, enable
        from keep.models import Command

        body = Command(command_id=item["command_id"], expected_revision=item["expected_revision"])
        (enable if self.on else disable)(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        state = "on" if self.on else "off"
        return f"{plural(count, 'window')} already turned {state} {_was(count)} left out."

    def inverse(self, item):
        other = "maintenance.disable" if self.on else "maintenance.enable"
        return {"kind": other, "args": {"window_id": item["target"]["id"]}}


@register
class MaintenanceEnable(WindowToggle):
    kind = "maintenance.enable"
    icon = "power"
    tool = "propose_maintenance_enable"
    description = (
        "Prepare turning maintenance windows on again. Nothing changes until the user approves."
    )
    on = True


@register
class MaintenanceDisable(WindowToggle):
    kind = "maintenance.disable"
    icon = "power"
    tool = "propose_maintenance_disable"
    description = (
        "Prepare turning maintenance windows off: they stay, but stop suppressing new "
        "alerts. Nothing changes until the user approves."
    )
    on = False


# Presets ---------------------------------------------------------------------------

PRESET_FIELDS = ("name", "cel", "sort", "columns", "group_by", "noisy")
PRESET_WORDS = {
    "name": "name",
    "cel": "filter",
    "sort": "sort",
    "columns": "columns",
    "group_by": "grouping",
    "noisy": "sound",
}
# The new-preset form's defaults (preset operations 3).
DEFAULT_COLUMNS = [
    "severity",
    "display_status",
    "message",
    "application",
    "component",
    "timestamp",
    "assignee_id",
]
DEFAULT_SORT = [{"field": "timestamp", "direction": "desc"}]


class SortArgs(ToolArgs):
    field: str = Field(max_length=64, description="A sortable alert field, such as timestamp.")
    direction: Literal["asc", "desc"]


class PresetCreateArgs(ToolArgs):
    name: str = Field(min_length=1, max_length=128)
    cel: str = Field(min_length=1, max_length=16384, description="Keep CEL filter.")
    columns: list[str] | None = Field(
        default=None,
        min_length=1,
        max_length=30,
        description="Ordered alert fields to show; omit for the default columns.",
    )
    sort: list[SortArgs] | None = Field(
        default=None, min_length=1, max_length=3, description="Omit for newest first."
    )
    group_by: str | None = Field(default=None, description="One field to group by, or omit.")
    noisy: bool = Field(default=False, description="Sound an alarm while it has alerts.")


class PresetEditArgs(ToolArgs):
    preset_id: str = Field(description="A preset a tool returned in this chat.")
    name: str | None = Field(default=None, min_length=1, max_length=128)
    cel: str | None = Field(default=None, min_length=1, max_length=16384)
    columns: list[str] | None = Field(default=None, min_length=1, max_length=30)
    sort: list[SortArgs] | None = Field(default=None, min_length=1, max_length=3)
    group_by: str | None = Field(
        default=None, description='A field to group by, or "" for no grouping.'
    )
    noisy: bool | None = None
    _id = field_validator("preset_id")(uuid_text)


def preset_definition(data):
    from keep.configuration.models import PresetDefinition

    return checked(PresetDefinition, data).model_dump()


def check_preset_cel(cel):
    from keep.cel import compile_expression
    from keep.shared.errors import unavailable

    try:
        compile_expression(cel)
    except CELValidationError:
        raise AppError("invalid_cel", "The filter isn't valid CEL.", 422) from None
    except CELUnavailableError:
        raise unavailable("cel_compilation_unavailable") from None


def unique_name(conn, ctx, table, name, resource_id=None):
    from psycopg import sql

    from keep.configuration.models import name_key

    found = conn.execute(
        sql.SQL(
            "SELECT 1 FROM {} WHERE tenant_id=%s AND name_key=%s AND deleted_at IS NULL AND id<>%s"
        ).format(sql.Identifier(table)),
        (ctx.tenant_id, name_key(name), resource_id or uuid4()),
    ).fetchone()
    if found:
        raise AppError("name_unavailable", f"The name {quoted(name)} is already used here.", 409)


def _definition_row(conn, ctx, table, resource_id):
    from keep.configuration.routes import get_definition

    return get_definition(conn, ctx.tenant_id, table, resource_id)


def _stored(row_, fields):
    from keep.configuration.routes import public

    data = public(row_)
    return {key: data[key] for key in fields}


def preset_target(preset_id, name):
    return {"type": "preset", "id": str(preset_id), "title": name}


def preset_users(conn, ctx, preset_id):
    return [
        found["name"]
        for found in conn.execute(
            """SELECT DISTINCT d.name FROM dashboard_panels p JOIN dashboards d
            ON d.tenant_id=p.tenant_id AND d.id=p.dashboard_id
            WHERE p.tenant_id=%s AND p.preset_id=%s AND d.deleted_at IS NULL ORDER BY d.name""",
            (ctx.tenant_id, preset_id),
        ).fetchall()
    ]


def preset_rows(old, new):
    """Rows for the fields a preset edit changes (spec assistant 3: presets)."""
    rows = []
    if old["name"] != new["name"]:
        rows.append(row("Name", "text", old=old["name"], new=new["name"]))
    if old["cel"] != new["cel"]:
        rows.append(row("Filter", "cel_diff", diff=word_diff(old["cel"], new["cel"])))
    rows += columns_rows(old["columns"], new["columns"])
    if old["sort"] != new["sort"]:
        rows.append(row("Sort", "text", old=sort_text(old["sort"]), new=sort_text(new["sort"])))
    if old["group_by"] != new["group_by"]:
        rows.append(
            row(
                "Group by",
                "text",
                old=grouping_text(old["group_by"]),
                new=grouping_text(new["group_by"]),
            )
        )
    if old["noisy"] != new["noisy"]:
        rows.append(
            row("Sound", "text", old=sound_text(old["noisy"]), new=sound_text(new["noisy"]))
        )
    return rows


def _configuration_conflict(conn, ctx, item, kind):
    return latest_change(
        conn,
        ctx,
        """SELECT actor_id,actor_label,recorded_at FROM configuration_activity
        WHERE tenant_id=%s AND resource_kind=%s AND resource_id=%s
        ORDER BY revision DESC,recorded_at DESC LIMIT 1""",
        (ctx.tenant_id, kind, item["target"]["id"]),
        kind,
    )


class PresetOperation(Operation):
    target_type = "preset"
    noun = ("preset", "presets")

    def conflict(self, conn, ctx, item):
        return _configuration_conflict(conn, ctx, item, "preset"), []


@register
class PresetCreate(PresetOperation):
    kind = "preset.create"
    icon = "preset"
    tool = "propose_preset_create"
    description = (
        "Prepare a new shared preset: a saved alert filter (CEL) with its columns, sort, "
        "optional grouping and optional alarm. Nothing changes until the user approves."
    )
    Args = PresetCreateArgs

    def targets(self, args):
        return [args.model_dump(mode="json")]

    def title(self, conn, ctx, args, count):
        return "New preset"

    def preview(self, conn, ctx, target):
        definition = preset_definition(
            {
                "name": target["name"],
                "cel": target["cel"],
                "columns": target.get("columns") or DEFAULT_COLUMNS,
                "sort": target.get("sort") or DEFAULT_SORT,
                "group_by": target.get("group_by") or None,
                "noisy": bool(target.get("noisy")),
            }
        )
        check_preset_cel(definition["cel"])
        unique_name(conn, ctx, "presets", definition["name"])
        fields = [
            row("Name", "text", new=definition["name"]),
            cel_row("Filter", definition["cel"]),
            row("Sort", "text", new=sort_text(definition["sort"])),
            row(
                "Columns",
                "chips",
                new={"added": [], "removed": [], "kept": [label(c) for c in definition["columns"]]},
            ),
            row("Group by", "text", new=grouping_text(definition["group_by"])),
            row("Sound", "text", new=sound_text(definition["noisy"])),
        ]
        count = current_matches(ctx, definition["cel"])
        if count is not None:
            fields.append(row("Test", "test", text=f"Matches {matches_text(count)} now."))
        return Draft(
            target={"type": "preset", "title": definition["name"]},
            fields=fields,
            expected_revision=None,
            payload=definition,
        )

    def execute(self, request, ctx, item):
        from keep.configuration.models import PresetCreate as Body
        from keep.configuration.routes import create_preset

        create_preset(
            ctx.tenant_id,
            Body.model_validate({"command_id": item["command_id"], **item["payload"]}),
            request,
        )


@register
class PresetEdit(PresetOperation):
    kind = "preset.edit"
    icon = "preset"
    tool = "propose_preset_edit"
    description = (
        "Prepare changing a shared preset: its filter (CEL), columns, sort, grouping, alarm "
        "or name. Give only what changes; columns and sort replace the whole list. "
        "Nothing changes until the user approves."
    )
    Args = PresetEditArgs

    def targets(self, args):
        target = args.model_dump(mode="json")
        if all(target[key] is None for key in PRESET_FIELDS):
            raise ProposalRefused("Say what to change in the preset.")
        return [target]

    def title(self, conn, ctx, args, count):
        try:
            name = _definition_row(conn, ctx, "presets", args.preset_id)["name"]
        except AppError:
            return "Change a preset"
        return f"Change {quoted(name)}"

    def actions(self, args):
        return [
            {
                "kind": "open",
                "label": "Open preset",
                "ref": {"type": "preset", "id": args.preset_id},
            }
        ]

    def preview(self, conn, ctx, target):
        stored = _definition_row(conn, ctx, "presets", target["preset_id"])
        current = _stored(stored, PRESET_FIELDS)
        given = {key: target[key] for key in PRESET_FIELDS if target.get(key) is not None}
        if "group_by" in given:
            given["group_by"] = given["group_by"] or None
        definition = preset_definition({**current, **given})
        if definition == current:
            return None
        if definition["cel"] != current["cel"]:
            check_preset_cel(definition["cel"])
        if definition["name"] != current["name"]:
            unique_name(conn, ctx, "presets", definition["name"], target["preset_id"])
        fields = preset_rows(current, definition)
        if not fields:
            return None
        if definition["cel"] != current["cel"]:
            count = current_matches(ctx, definition["cel"])
            if count is not None:
                was = current_matches(ctx, current["cel"])
                fields.append(row("Test", "test", text=f"Now matches {matches_text(count, was)}."))
            users = preset_users(conn, ctx, target["preset_id"])
            if users:
                shown = users[:5] + ([f"{len(users) - 5} more"] if len(users) > 5 else [])
                fields.append(
                    row(
                        "Used by",
                        "text",
                        new=f"{plural(len(users), 'dashboard')}: {joined(shown)}",
                    )
                )
        return Draft(
            target=preset_target(stored["id"], current["name"]),
            fields=fields,
            expected_revision=str(stored["revision"]),
            payload=definition,
            before=current,
            unchanged_fields=[
                PRESET_WORDS[key] for key in PRESET_FIELDS if definition[key] == current[key]
            ],
        )

    def execute(self, request, ctx, item):
        from keep.configuration.models import PresetReplace
        from keep.configuration.routes import replace_preset

        body = PresetReplace.model_validate(
            {
                "command_id": item["command_id"],
                "expected_revision": item["expected_revision"],
                **item["payload"],
            }
        )
        replace_preset(ctx.tenant_id, item["target"]["id"], body, request)

    def unchanged_note(self, count):
        return f"{plural(count, 'preset')} already set that way {_was(count)} left out."

    def inverse(self, item):
        before = dict(item["before"])
        before["group_by"] = before.get("group_by") or ""
        return {"kind": "preset.edit", "args": {"preset_id": item["target"]["id"], **before}}


# Dashboards ------------------------------------------------------------------------

GRID_COLUMNS = 12
GRID_ROWS = 100
ASSISTANT_PANELS = ("count", "incident_count", "table")
TYPE_NAMES = {
    "count": "Count",
    "incident_count": "Incident count",
    "table": "Alert table",
    "html": "HTML",
    "image": "Image",
    "servicenow": "ServiceNow",
    "grafana": "Grafana",
}
INCIDENT_STATUSES = {
    "both": "Firing and investigating",
    "open": "Firing",
    "investigating": "Investigating",
}


def overlaps(a, b):
    return (
        a["x"] < b["x"] + b["w"]
        and b["x"] < a["x"] + a["w"]
        and a["y"] < b["y"] + b["h"]
        and b["y"] < a["y"] + a["h"]
    )


def first_gap(panels, w, h):
    """The first row-major (x, y) where a w×h panel fits, or None (dashboards 4)."""
    for y in range(GRID_ROWS - h + 1):
        for x in range(GRID_COLUMNS - w + 1):
            candidate = {"x": x, "y": y, "w": w, "h": h}
            if not any(overlaps(candidate, panel) for panel in panels):
                return x, y
    return None


def _order(panel):
    return (panel["y"], panel["x"], str(panel["id"]))


def compact(panels):
    """Vertical gravity without passing an earlier horizontal blocker (dashboards 4)."""
    settled = []
    for panel in sorted(panels, key=_order):
        blockers = [
            other
            for other in settled
            if panel["x"] < other["x"] + other["w"] and other["x"] < panel["x"] + panel["w"]
        ]
        top = max((other["y"] + other["h"] for other in blockers), default=0)
        settled.append({**panel, "y": top})
    return sorted(settled, key=_order)


def place(panels, panel_id, patch):
    """The editor's resize: the edited panel first, collisions pushed down, then
    compacted (keep-frontend lib/dashboard-layout.ts ``placePanel``). None when it
    no longer fits the grid."""
    original = next(panel for panel in panels if panel["id"] == panel_id)
    edited = {**original, **patch}
    if (
        edited["w"] < 3
        or edited["h"] < 2
        or edited["x"] < 0
        or edited["y"] < 0
        or edited["x"] + edited["w"] > GRID_COLUMNS
    ):
        return None
    settled = [edited]
    for panel in sorted(panels, key=_order):
        if panel["id"] == panel_id:
            continue
        moved = dict(panel)
        collisions = [other for other in settled if overlaps(moved, other)]
        while collisions:
            moved["y"] = max(other["y"] + other["h"] for other in collisions)
            collisions = [other for other in settled if overlaps(moved, other)]
        settled.append(moved)
    result = compact(settled)
    if any(panel["y"] + panel["h"] > GRID_ROWS for panel in result):
        return None
    return result


def restored(panels, spots):
    """Undo of a resize: the panels it moved back at their earlier places, the others
    where they are. None when that no longer fits (the board changed since)."""
    result = [
        {**panel, "x": spots[panel["id"]]["x"], "y": spots[panel["id"]]["y"]}
        if panel["id"] in spots
        else panel
        for panel in panels
    ]
    if any(
        panel["x"] < 0
        or panel["y"] < 0
        or panel["x"] + panel["w"] > GRID_COLUMNS
        or panel["y"] + panel["h"] > GRID_ROWS
        for panel in result
    ):
        return None
    if any(overlaps(a, b) for index, a in enumerate(result) for b in result[index + 1 :]):
        return None
    return result


def threshold_text(thresholds):
    """'Amber from 5, red from 10' or 'None'."""
    items = sorted(thresholds or (), key=lambda item: int(item["lower_bound"]))
    if not items:
        return "None"
    parts = [
        f"{item['color'] if item['color'].startswith('#') else item['color'].replace('-', ' ')}"
        f" from {item['lower_bound']}"
        for item in items
    ]
    text = ", ".join(parts)
    return text[0].upper() + text[1:]


def panel_title(panel, names):
    """The title a panel shows: its own or its type's default (dashboards 3)."""
    if panel.get("title"):
        return panel["title"]
    kind = panel.get("type", "count")
    preset = names.get(str(panel.get("preset_id")), "Preset")
    if kind == "incident_count":
        return f"{preset} incidents"
    if kind in ("count", "table"):
        return preset
    if kind == "servicenow":
        return f"{panel.get('team')} tickets"
    if kind == "image" and panel.get("alt"):
        return panel["alt"]
    return TYPE_NAMES.get(kind, "Panel")


def layout_row(panels, names, states):
    return row(
        "Layout",
        "layout",
        new={
            "columns": GRID_COLUMNS,
            "panels": [
                {
                    "x": panel["x"],
                    "y": panel["y"],
                    "w": panel["w"],
                    "h": panel["h"],
                    "title": panel_title(panel, names),
                    "state": states.get(panel["id"], "same"),
                }
                for panel in sorted(panels, key=_order)
            ],
        },
    )


def preset_names(conn, ctx, panels, extra=()):
    ids = sorted(
        {str(p["preset_id"]) for p in panels if p.get("preset_id")} | {str(i) for i in extra if i}
    )
    if not ids:
        return {}
    return {
        str(found["id"]): found["name"]
        for found in conn.execute(
            "SELECT id,name FROM presets WHERE tenant_id=%s AND id=ANY(%s::uuid[]) AND deleted_at IS NULL",
            (ctx.tenant_id, ids),
        ).fetchall()
    }


def require_preset(names, preset_id):
    if str(preset_id) not in names:
        raise AppError("not_found", "That preset doesn't exist here or you can't see it.", 404)


def canonical_thresholds(values):
    """Thresholds as a panel stores them: increasing bounds, as strings."""
    from keep.configuration.models import Threshold

    return [
        Threshold.model_validate(
            {"lower_bound": str(item["lower_bound"]), "color": item["color"]}
        ).model_dump()
        for item in sorted(values or (), key=lambda item: int(item["lower_bound"]))
    ]


def new_panel(spec, panels):
    """A new panel from tool arguments, placed in the first free spot."""
    kind = spec.get("type") or "count"
    w = spec.get("w") or (6 if kind == "table" else 3)
    h = spec.get("h") or (6 if kind == "table" else 2)
    spot = first_gap(panels, w, h)
    if spot is None:
        raise AppError(
            "no_room", "There is no room for this panel; make other panels smaller.", 409
        )
    title = (spec.get("title") or "").strip() or None
    panel = {
        "id": str(uuid4()),
        "type": kind,
        "title": title,
        "x": spot[0],
        "y": spot[1],
        "w": w,
        "h": h,
        "preset_id": spec["preset_id"],
    }
    if kind == "table":
        panel["rows"] = spec.get("rows") or 10
    else:
        panel["thresholds"] = canonical_thresholds(spec.get("thresholds"))
    if kind == "incident_count":
        panel["incident_status"] = spec.get("incident_status") or "both"
    return panel


def counts_text(panel, names):
    """What a panel shows: 'Alerts of “Payments”', 'Incidents of “Payments” alerts ·
    Firing and investigating' or 'The latest 10 alerts of “Payments”'."""
    preset = quoted(names.get(str(panel["preset_id"]), "Preset"))
    if panel["type"] == "incident_count":
        return f"Incidents of {preset} alerts · {INCIDENT_STATUSES[panel['incident_status']]}"
    if panel["type"] == "table":
        return f"The latest {plural(panel['rows'], 'alert')} of {preset}"
    return f"Alerts of {preset}"


def panel_rows(panel, names):
    """A new panel's settings as plain rows (the card's definition list)."""
    rows = [
        row("Type", "text", new=TYPE_NAMES[panel["type"]]),
        row("Title", "text", new=panel_title(panel, names)),
        row(
            "Shows" if panel["type"] == "table" else "Counts", "text", new=counts_text(panel, names)
        ),
    ]
    if panel["type"] != "table":
        rows.append(row("Colour", "text", new=threshold_text(panel["thresholds"])))
    return rows


def check_spec(spec, where="panel"):
    if (spec.get("type") or "count") == "table" and spec.get("thresholds"):
        raise ProposalRefused(f"An alert table {where} has no thresholds.")


def dashboard_definition(name, panels):
    from keep.configuration.models import DashboardDefinition

    checked(DashboardDefinition, {"name": name, "panels": panels})


class ThresholdArgs(ToolArgs):
    lower_bound: int = Field(ge=0, le=2**53, description="The count the color starts at.")
    color: str = Field(
        pattern=THRESHOLD_COLOR,
        description="red, orange, amber, green, teal, blue, purple or gray (light-, dark- "
        "shades), or #RRGGBB.",
    )


class PanelArgs(ToolArgs):
    type: Literal["count", "incident_count", "table"] = Field(
        default="count",
        description="count (alerts of a preset), incident_count (incidents they are in) "
        "or table (the preset's latest alerts).",
    )
    preset_id: str = Field(description="A preset a tool returned in this chat.")
    title: str | None = Field(default=None, max_length=120, description="Omit for the default.")
    thresholds: list[ThresholdArgs] = Field(default_factory=list, max_length=3)
    incident_status: Literal["open", "investigating", "both"] = Field(
        default="both", description="incident_count only: which incident statuses count."
    )
    rows: int = Field(default=10, ge=1, le=50, description="table only: alerts shown.")
    w: int | None = Field(default=None, ge=3, le=12, description="Width in columns (of 12).")
    h: int | None = Field(default=None, ge=2, le=100, description="Height in grid units.")
    _preset = field_validator("preset_id")(uuid_text)


class DashboardCreateArgs(ToolArgs):
    name: str = Field(min_length=1, max_length=128)
    panels: list[PanelArgs] = Field(default_factory=list, max_length=24)


class AddPanelArgs(PanelArgs):
    dashboard_id: str = Field(description="A dashboard a tool returned in this chat.")
    _dashboard = field_validator("dashboard_id")(uuid_text)


class EditPanelArgs(ToolArgs):
    dashboard_id: str = Field(description="A dashboard a tool returned in this chat.")
    panel_id: str = Field(description="One of its Count, Incident count or Alert table panels.")
    title: str | None = Field(
        default=None, max_length=120, description='New title, or "" for the default title.'
    )
    preset_id: str | None = None
    thresholds: list[ThresholdArgs] | None = Field(
        default=None, max_length=3, description="The new full list; [] for none."
    )
    w: int | None = Field(default=None, ge=3, le=12)
    h: int | None = Field(default=None, ge=2, le=100)
    _dashboard = field_validator("dashboard_id")(uuid_text)
    _panel = field_validator("panel_id")(uuid_text)
    _preset = field_validator("preset_id")(_optional_uuid)


def dashboard_target(dashboard):
    return {"type": "dashboard", "id": str(dashboard["id"]), "title": dashboard["name"]}


def _dashboard(conn, ctx, dashboard_id):
    from keep.configuration.routes import public

    return public(_definition_row(conn, ctx, "dashboards", dashboard_id))


def replace_dashboard(request, ctx, item):
    from keep.configuration.models import DashboardReplace
    from keep.configuration.routes import replace_dashboard as handler

    body = DashboardReplace.model_validate(
        {
            "command_id": item["command_id"],
            "expected_revision": item["expected_revision"],
            **item["payload"],
        }
    )
    handler(ctx.tenant_id, item["target"]["id"], body, request)


class DashboardOperation(Operation):
    target_type = "dashboard"
    noun = ("dashboard", "dashboards")

    def conflict(self, conn, ctx, item):
        return _configuration_conflict(conn, ctx, item, "dashboard"), []


@register
class DashboardCreate(DashboardOperation):
    kind = "dashboard.create"
    icon = "dashboard"
    tool = "propose_dashboard_create"
    description = (
        "Prepare a new dashboard with Count, Incident count or Alert table panels from "
        "existing presets; panels are placed in order in the first free spot. Nothing "
        "changes until the user approves."
    )
    Args = DashboardCreateArgs

    def targets(self, args):
        target = args.model_dump(mode="json")
        for spec in target["panels"]:
            check_spec(spec)
        return [target]

    def title(self, conn, ctx, args, count):
        return f"New dashboard {quoted(args.name.strip())}"

    def contents(self, items):
        panels = items[0]["payload"]["panels"]
        return f"{super().contents(items)} with {plural(len(panels), 'panel')}"

    def preview(self, conn, ctx, target):
        specs = target["panels"]
        names = preset_names(conn, ctx, [], [spec["preset_id"] for spec in specs])
        panels = []
        for spec in specs:
            require_preset(names, spec["preset_id"])
            panels.append(new_panel(spec, panels))
        dashboard_definition(target["name"], panels)
        from keep.configuration.models import name as display_name

        name = display_name(target["name"])
        unique_name(conn, ctx, "dashboards", name)
        used = list(dict.fromkeys(names[str(p["preset_id"])] for p in panels))
        summary = (
            f"{plural(len(panels), 'panel')} from the preset{'s' if len(used) != 1 else ''} "
            f"{joined(used)}"
            if panels
            else "No panels yet"
        )
        fields = [row("Name", "text", new=name)]
        if panels:
            fields.append(layout_row(panels, names, {p["id"]: "new" for p in panels}))
        fields.append(row("Panels", "text", new=summary))
        return Draft(
            target={"type": "dashboard", "title": name},
            fields=fields,
            expected_revision=None,
            payload={"name": name, "panels": panels},
        )

    def execute(self, request, ctx, item):
        from keep.configuration.models import DashboardCreate as Body
        from keep.configuration.routes import create_dashboard

        create_dashboard(
            ctx.tenant_id,
            Body.model_validate({"command_id": item["command_id"], **item["payload"]}),
            request,
        )


@register
class DashboardAddPanel(DashboardOperation):
    kind = "dashboard.add_panel"
    icon = "dashboard"
    tool = "propose_dashboard_add_panel"
    description = (
        "Prepare adding a Count, Incident count or Alert table panel to a dashboard, in the "
        "first free spot. Other panels stay as they are. Nothing changes until the user "
        "approves."
    )
    Args = AddPanelArgs

    def targets(self, args):
        target = args.model_dump(mode="json")
        check_spec(target)
        return [target]

    def title(self, conn, ctx, args, count):
        try:
            name = _dashboard(conn, ctx, args.dashboard_id)["name"]
        except AppError:
            return "Add a dashboard panel"
        return f"Add a panel to {quoted(name)}"

    def actions(self, args):
        ref = {"type": "dashboard", "id": args.dashboard_id}
        return [{"kind": "open", "label": "Open dashboard", "ref": ref}]

    def preview(self, conn, ctx, target):
        dashboard = _dashboard(conn, ctx, target["dashboard_id"])
        panels = dashboard["panels"]
        if len(panels) >= 24:
            raise AppError("dashboard_full", "A dashboard holds at most 24 panels.", 409)
        names = preset_names(conn, ctx, panels, [target["preset_id"]])
        require_preset(names, target["preset_id"])
        panel = new_panel(target, panels)
        dashboard_definition(dashboard["name"], panels + [panel])
        return Draft(
            target=dashboard_target(dashboard),
            fields=[layout_row(panels + [panel], names, {panel["id"]: "new"})]
            + panel_rows(panel, names),
            expected_revision=str(dashboard["revision"]),
            payload={"name": dashboard["name"], "panels": panels + [panel]},
        )

    def execute(self, request, ctx, item):
        replace_dashboard(request, ctx, item)


def moved_text(moved, names):
    titles = [quoted(panel_title(panel, names)) for panel in moved]
    return f"{joined(titles)} move{'s' if len(titles) == 1 else ''} to make room"


@register
class DashboardEditPanel(DashboardOperation):
    kind = "dashboard.edit_panel"
    icon = "dashboard"
    tool = "propose_dashboard_edit_panel"
    description = (
        "Prepare changing one Count, Incident count or Alert table panel on a dashboard: "
        "its title, preset, thresholds or size. Give only what changes. Nothing changes "
        "until the user approves."
    )
    Args = EditPanelArgs

    def targets(self, args):
        target = args.model_dump(mode="json")
        if all(target[key] is None for key in ("title", "preset_id", "thresholds", "w", "h")):
            raise ProposalRefused("Say what to change: title, preset, thresholds or size.")
        return [target]

    def title(self, conn, ctx, args, count):
        try:
            dashboard = _dashboard(conn, ctx, args.dashboard_id)
            panel = next(p for p in dashboard["panels"] if p["id"] == args.panel_id)
        except (AppError, StopIteration):
            return "Change a dashboard panel"
        return f"Change panel {quoted(panel_title(panel, preset_names(conn, ctx, [panel])))}"

    def preview(self, conn, ctx, target):
        dashboard = _dashboard(conn, ctx, target["dashboard_id"])
        panels = dashboard["panels"]
        panel = next((p for p in panels if p["id"] == target["panel_id"]), None)
        if panel is None:
            raise AppError("not_found", "That panel isn't on this dashboard.", 404)
        if panel["type"] not in ASSISTANT_PANELS:
            raise AppError(
                "panel_not_supported",
                "The assistant changes only Count, Incident count and Alert table panels.",
                422,
            )
        names = preset_names(conn, ctx, panels, [target.get("preset_id")])
        changed = dict(panel)
        if target.get("title") is not None:
            changed["title"] = target["title"].strip() or None
        if target.get("preset_id") is not None:
            require_preset(names, target["preset_id"])
            changed["preset_id"] = target["preset_id"]
        if target.get("thresholds") is not None:
            if panel["type"] == "table":
                raise AppError("invalid_definition", "An alert table panel has no thresholds.", 422)
            changed["thresholds"] = canonical_thresholds(target["thresholds"])
        w, h = target.get("w") or panel["w"], target.get("h") or panel["h"]
        # An Undo carries the places its resize changed and puts them back if it can.
        spots = target.get("layout") or {}
        sized = [{**p, "w": w, "h": h} if p["id"] == panel["id"] else p for p in panels]
        layout = restored(sized, spots) if spots else None
        if layout is None:
            layout = panels
            if (w, h) != (panel["w"], panel["h"]):
                x = spots.get(panel["id"], panel)["x"]
                layout = place(panels, panel["id"], {"x": min(x, GRID_COLUMNS - w), "w": w, "h": h})
                if layout is None:
                    raise AppError("no_room", "There is no room to make the panel that size.", 409)
        placed = {p["id"]: p for p in layout}
        changed.update({key: placed[panel["id"]][key] for key in ("x", "y", "w", "h")})
        result, moved = [], []
        for other in panels:
            if other["id"] == panel["id"]:
                result.append(changed)
                continue
            spot = placed[other["id"]]
            if (spot["x"], spot["y"]) != (other["x"], other["y"]):
                if other["type"] not in ASSISTANT_PANELS:
                    raise AppError(
                        "panel_would_move",
                        f"That size would move the {TYPE_NAMES[other['type']]} panel "
                        f"{quoted(panel_title(other, names))}; resize it on the dashboard.",
                        409,
                    )
                moved.append(other)
                other = {**other, "x": spot["x"], "y": spot["y"]}
            result.append(other)
        if changed == panel and not moved:
            return None
        dashboard_definition(dashboard["name"], result)
        fields, before, unchanged = [], {}, []
        if (changed["w"], changed["h"]) != (panel["w"], panel["h"]):
            states = {panel["id"]: "changed", **{p["id"]: "changed" for p in moved}}
            fields.append(layout_row(result, names, states))
        old_title, new_title = panel_title(panel, names), panel_title(changed, names)
        if changed["title"] != panel["title"]:
            fields.append(row("Title", "text", old=old_title, new=new_title))
            before["title"] = panel["title"] or ""
        else:
            unchanged.append("title")
        if changed["preset_id"] != panel["preset_id"]:
            fields.append(
                row(
                    "Preset",
                    "text",
                    old=names.get(str(panel["preset_id"]), "Preset"),
                    new=names.get(str(changed["preset_id"]), "Preset"),
                )
            )
            before["preset_id"] = str(panel["preset_id"])
        else:
            unchanged.append("preset")
        if panel["type"] != "table":
            if changed["thresholds"] != panel["thresholds"]:
                fields.append(
                    row(
                        "Colour",
                        "text",
                        old=threshold_text(panel["thresholds"]),
                        new=threshold_text(changed["thresholds"]),
                    )
                )
                before["thresholds"] = [
                    {"lower_bound": int(item["lower_bound"]), "color": item["color"]}
                    for item in panel["thresholds"]
                ]
            else:
                unchanged.append("colour")
        if changed["w"] != panel["w"]:
            fields.append(
                row(
                    "Width",
                    "text",
                    old=plural(panel["w"], "column"),
                    new=plural(changed["w"], "column"),
                )
            )
            before["w"] = panel["w"]
        if changed["h"] != panel["h"]:
            fields.append(
                row(
                    "Height",
                    "text",
                    old=plural(panel["h"], "unit"),
                    new=plural(changed["h"], "unit"),
                )
            )
            before["h"] = panel["h"]
        if (changed["w"], changed["h"]) == (panel["w"], panel["h"]):
            unchanged.append("size")
        if layout is not panels:
            # Undo restores these places too, not only the old size.
            before["layout"] = {p["id"]: {"x": p["x"], "y": p["y"]} for p in [panel, *moved]}
        if moved:
            fields.append(row("Moves", "text", new=moved_text(moved, names)))
        return Draft(
            target=dashboard_target(dashboard),
            fields=fields,
            expected_revision=str(dashboard["revision"]),
            payload={"name": dashboard["name"], "panels": result},
            before={"panel_id": panel["id"], **before},
            unchanged_fields=unchanged,
        )

    def execute(self, request, ctx, item):
        replace_dashboard(request, ctx, item)

    def unchanged_note(self, count):
        return f"{plural(count, 'panel')} already set that way {_was(count)} left out."

    def inverse(self, item):
        return {
            "kind": "dashboard.edit_panel",
            "args": {"dashboard_id": item["target"]["id"], **item["before"]},
        }

    def left(self, item):
        # The panel's own values, as ``before`` writes them; other panels don't matter.
        panel = next(p for p in item["payload"]["panels"] if p["id"] == item["before"]["panel_id"])
        return {
            "title": panel["title"] or "",
            "preset_id": str(panel["preset_id"]),
            "thresholds": [
                {"lower_bound": int(bound["lower_bound"]), "color": bound["color"]}
                for bound in panel.get("thresholds") or ()
            ],
            "w": panel["w"],
            "h": panel["h"],
        }


# Correlation rules -----------------------------------------------------------------

RULE_FIELDS = ("name", "description", "severity", "window_minutes", "group_by", "conditions")
RULE_WORDS = {
    "name": "name",
    "description": "description",
    "severity": "severity",
    "window_minutes": "window",
    "group_by": "grouping",
    "conditions": "conditions",
}
# The reasons a rule reports for a reset (correlation 5; SC 9).
RESET_WARNINGS = {
    "logic_changed": (
        "This edit resets evidence: the rule clears what it has collected and starts again "
        "with alerts that arrive after the change. Incidents it already created stay as "
        "they are. Reset reason: logic changed."
    ),
    "grouping_changed": (
        "This edit changes grouping: the rule starts new groups and clears what it has "
        "collected, and new incidents use the new grouping. Incidents it already created "
        "stay as they are. Reset reason: grouping changed."
    ),
}
EXCLUSIONS = {
    "not_firing": "it isn't firing",
    "suppressed": "it is suppressed",
    "active_ownership": "it is already in an incident",
    "invalid_group": "it has no grouping value",
}


class ConditionArgs(ToolArgs):
    label: str = Field(min_length=1, max_length=100, description="The condition's name.")
    cel: str = Field(min_length=1, max_length=16384, description="Keep CEL the alert must match.")


class EditConditionArgs(ConditionArgs):
    id: str | None = Field(default=None, description="The existing condition's ID, if any.")
    _id = field_validator("id")(_optional_uuid)


class RuleCreateArgs(ToolArgs):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=10000)
    severity: Severity = Field(
        description="Severity of the incidents it creates; the user states it, never assume."
    )
    conditions: list[ConditionArgs] = Field(min_length=1, max_length=10)
    group_by: list[str] = Field(default_factory=list, max_length=3)
    window_minutes: int = Field(default=10, ge=1, le=1440)
    test_alert_ids: list[str] = Field(
        default_factory=list,
        max_length=5,
        description="Alerts from this chat to test the rule against.",
    )
    _alerts = field_validator("test_alert_ids")(lambda values: _ids(values) if values else values)


class RuleEditArgs(ToolArgs):
    rule_id: str = Field(description="A rule a tool returned in this chat.")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    severity: Severity | None = None
    conditions: list[EditConditionArgs] | None = Field(
        default=None,
        min_length=1,
        max_length=10,
        description="The new full list; keep each existing condition's id.",
    )
    group_by: list[str] | None = Field(default=None, max_length=3)
    window_minutes: int | None = Field(default=None, ge=1, le=1440)
    _id = field_validator("rule_id")(uuid_text)


class RuleIdsArgs(ToolArgs):
    rule_ids: Ids = Field(description="Rules a tool returned in this chat.")
    _unique = field_validator("rule_ids")(_ids)


def reset_reason(previous, submitted):
    """The reset reason a rule edit would report, or None (correlation 5; SC 9).

    The decision is the rule's own, made as ``repository.persist`` makes it: the
    pure edit classifier ``edit_rule`` compares the stored and submitted conditions
    (by source only), grouping and window; a rule blocked by a Kafka schema always
    resets.
    """
    from keep.correlation.evidence import Condition, EvidenceState, edit_rule
    from keep.correlation.models import grouping
    from keep.correlation.repository import _SourceOnly, core_rule

    if previous.get("kafka_schema_blocked"):
        return (
            "grouping_changed" if previous["group_by"] != submitted["group_by"] else "logic_changed"
        )
    old = core_rule(previous, {c["id"]: _SourceOnly(c["cel"]) for c in previous["conditions"]})
    edited = edit_rule(
        EvidenceState(old),
        old.epoch_boundary,
        conditions=tuple(
            Condition(UUID(c["id"]), c["label"], _SourceOnly(c["cel"]))
            for c in submitted["conditions"]
        ),
        grouping=grouping(submitted["group_by"]),
        window_minutes=submitted["window_minutes"],
        enabled=previous["enabled"],
    ).rule
    if edited.grouping_generation != old.grouping_generation:
        return "grouping_changed"
    if edited.epoch != old.epoch:
        return "logic_changed"
    return None


def rule_definition(data):
    from keep.correlation.models import Definition

    return checked(Definition, data).model_dump()


def compile_rule(definition):
    from keep.correlation import repository

    repository.compile_conditions(definition)


def unique_rule_name(conn, ctx, name, rule_id=None):
    from keep.correlation.models import name_key

    found = conn.execute(
        "SELECT 1 FROM correlation_rules WHERE tenant_id=%s AND name_key=%s AND deleted_at IS NULL AND id<>%s",
        (ctx.tenant_id, name_key(name), rule_id or uuid4()),
    ).fetchone()
    if found:
        raise AppError("name_unavailable", f"The name {quoted(name)} is already used here.", 409)


def matched_conditions(conn, ctx, definition, alert_ids):
    """'Tested: …' from the rule test (``POST /correlation-rules/test``), or None."""
    from keep.alerts.state import retained
    from keep.cel.catalog import alert_name
    from keep.correlation.models import TestRequest
    from keep.correlation.routes import test_rule

    parts = []
    for alert_id in alert_ids:
        try:
            alert = retained(conn, ctx.tenant_id, alert_id)
            result = test_rule(
                ctx.tenant_id,
                TestRequest.model_validate({**definition, "alert_id": alert_id}),
                ctx.request,
            )["data"]
        except AppError:
            continue
        name = alert_name(alert) or alert.get("message") or "Alert"
        labels = [item["label"] for item in result.get("conditions") or () if item["matches"]]
        text = f"{quoted(name)} matches {joined(labels) if labels else 'no condition'}"
        reasons = [
            EXCLUSIONS[code]
            for code in result.get("eligibility_exclusions") or ()
            if code in EXCLUSIONS
        ]
        if labels and reasons:
            text += f", but {joined(reasons)}"
        parts.append(text)
    return "Tested: " + "; ".join(parts) + "." if parts else None


def window_text(minutes):
    return plural(minutes, "minute")


def rule_target(rule):
    return {"type": "rule", "id": str(rule["id"]), "title": rule["name"]}


def _rule(conn, ctx, rule_id):
    from keep.correlation import repository

    return repository.get_rule(conn, ctx.tenant_id, rule_id)


def _rule_name(conn, ctx, rule_id):
    try:
        return _rule(conn, ctx, rule_id)["name"]
    except AppError:
        return None


def stored_rule(previous):
    from keep.correlation import repository

    return {
        **repository.definition(previous),
        "conditions": [dict(item) for item in previous["conditions"]],
        "group_by": list(previous["group_by"]),
    }


def submitted_conditions(previous, given):
    """The edited condition list. A condition the rule has keeps its ID, matched by
    the ID given or else by its label; any other condition is new and gets a new ID
    (an Undo that restores a removed condition adds it again)."""
    from keep.correlation.models import name_key

    existing = {item["id"] for item in previous}
    by_label = {name_key(item["label"]): item["id"] for item in previous}
    taken, result = set(), []
    for item in given:
        identity = item.get("id")
        if identity not in existing:
            identity = by_label.get(name_key(item["label"]))
        if identity is None or identity in taken:
            identity = str(uuid4())
        taken.add(identity)
        result.append({"id": identity, "label": item["label"], "cel": item["cel"]})
    return result


def condition_rows(old, new):
    rows = []
    before = {item["id"]: item for item in old}
    after_ids = {item["id"] for item in new}
    for item in new:
        previous = before.get(item["id"])
        if previous is None:
            rows.append(row(f"{item['label']} (new)", "cel_diff", diff=word_diff("", item["cel"])))
            continue
        if previous["label"] != item["label"]:
            rows.append(row("Condition name", "text", old=previous["label"], new=item["label"]))
        if previous["cel"] != item["cel"]:
            rows.append(
                row(item["label"], "cel_diff", diff=word_diff(previous["cel"], item["cel"]))
            )
    for item in old:
        if item["id"] not in after_ids:
            rows.append(
                row(f"{item['label']} (removed)", "cel_diff", diff=word_diff(item["cel"], ""))
            )
    kept_old = [item["id"] for item in old if item["id"] in after_ids]
    kept_new = [item["id"] for item in new if item["id"] in before]
    if kept_old != kept_new:
        rows.append(
            row(
                "Condition order",
                "text",
                old=", ".join(before[i]["label"] for i in kept_old),
                new=", ".join(item["label"] for item in new if item["id"] in before),
            )
        )
    return rows


def rule_rows(old, new):
    rows = []
    if old["name"] != new["name"]:
        rows.append(row("Name", "text", old=old["name"], new=new["name"]))
    if old["description"] != new["description"]:
        rows.append(
            row("Description", "text_diff", diff=word_diff(old["description"], new["description"]))
        )
    if old["severity"] != new["severity"]:
        rows.append(row("Creates", "severity", old=old["severity"], new=new["severity"]))
    if old["window_minutes"] != new["window_minutes"]:
        rows.append(
            row(
                "Within",
                "text",
                old=window_text(old["window_minutes"]),
                new=window_text(new["window_minutes"]),
            )
        )
    if old["group_by"] != new["group_by"]:
        rows.append(
            row(
                "Group by",
                "text",
                old=grouping_text(old["group_by"]),
                new=grouping_text(new["group_by"]),
            )
        )
    if old["conditions"] != new["conditions"]:
        rows += condition_rows(old["conditions"], new["conditions"])
    return rows


def rule_unchanged(old, new):
    """'name, DB lag condition, grouping, severity, turned on' (the mock's wording)."""
    words = [RULE_WORDS[key] for key in ("name", "description") if old[key] == new[key]]
    kept = {item["id"]: item for item in old["conditions"]}
    words += [
        f"{item['label']} condition" for item in new["conditions"] if kept.get(item["id"]) == item
    ]
    words += [
        RULE_WORDS[key]
        for key in ("window_minutes", "group_by", "severity")
        if old[key] == new[key]
    ]
    return words + ["turned on"]


class RuleOperation(Operation):
    target_type = "rule"
    noun = ("rule", "rules")

    def conflict(self, conn, ctx, item):
        reason = latest_change(
            conn,
            ctx,
            """SELECT actor_id,actor_label,recorded_at FROM correlation_rule_revisions
            WHERE tenant_id=%s AND rule_id=%s ORDER BY revision DESC LIMIT 1""",
            (ctx.tenant_id, item["target"]["id"]),
            "rule",
        )
        try:
            rule = _rule(conn, ctx, item["target"]["id"])
        except AppError:
            return reason, []
        return reason, [row("Turned on", "text", new=yes_no(rule["enabled"]))]


@register
class RuleCreate(RuleOperation):
    kind = "rule.create"
    icon = "rule"
    tool = "propose_rule_create"
    description = (
        "Prepare a new correlation rule: when alerts match all its conditions within the "
        "window (per group), it opens one incident of the given severity. It is created "
        "turned off; pass alerts from this chat in test_alert_ids to test it. Nothing "
        "changes until the user approves."
    )
    Args = RuleCreateArgs

    def targets(self, args):
        return [args.model_dump(mode="json")]

    def title(self, conn, ctx, args, count):
        return "New rule"

    def preview(self, conn, ctx, target):
        definition = rule_definition(
            {
                "name": target["name"],
                "description": target.get("description") or "",
                "severity": target["severity"],
                "conditions": [
                    {"id": str(uuid4()), "label": item["label"], "cel": item["cel"]}
                    for item in target["conditions"]
                ],
                "group_by": target.get("group_by") or [],
                "window_minutes": target.get("window_minutes") or 10,
            }
        )
        compile_rule(definition)
        unique_rule_name(conn, ctx, definition["name"])
        fields = [row("Name", "text", new=definition["name"])]
        if definition["description"]:
            fields.append(row("Description", "text", new=definition["description"]))
        # "When all of": each condition by its label, as code.
        fields += [cel_row(item["label"], item["cel"]) for item in definition["conditions"]]
        fields += [
            row("Within", "text", new=window_text(definition["window_minutes"])),
            row("Group by", "text", new=grouping_text(definition["group_by"])),
            row("Creates", "severity", new=definition["severity"]),
            row("Turned on", "text", new="No"),
        ]
        tested = matched_conditions(conn, ctx, definition, target.get("test_alert_ids") or ())
        if tested:
            fields.append(row("Test", "test", text=tested))
        return Draft(
            target={"type": "rule", "title": definition["name"]},
            fields=fields,
            expected_revision=None,
            payload=definition,
        )

    def execute(self, request, ctx, item):
        from keep.correlation.models import Create
        from keep.correlation.routes import create_turned_off

        create_turned_off(
            ctx.tenant_id,
            Create.model_validate({"command_id": item["command_id"], **item["payload"]}),
            request,
        )


@register
class RuleEdit(RuleOperation):
    kind = "rule.edit"
    icon = "rule"
    tool = "propose_rule_edit"
    description = (
        "Prepare changing a correlation rule: name, description, severity, conditions, "
        "window or grouping. Give only what changes; conditions replace the whole list. The "
        "card warns when the change resets the rule's evidence or grouping. Nothing changes "
        "until the user approves."
    )
    Args = RuleEditArgs

    def targets(self, args):
        target = args.model_dump(mode="json")
        if all(target[key] is None for key in RULE_FIELDS):
            raise ProposalRefused("Say what to change in the rule.")
        return [target]

    def title(self, conn, ctx, args, count):
        name = _rule_name(conn, ctx, args.rule_id)
        return f"Change {quoted(name)}" if name else "Change a rule"

    def actions(self, args):
        return [{"kind": "open", "label": "Open rule", "ref": {"type": "rule", "id": args.rule_id}}]

    def preview(self, conn, ctx, target):
        previous = _rule(conn, ctx, target["rule_id"])
        current = stored_rule(previous)
        given = {key: target[key] for key in RULE_FIELDS if target.get(key) is not None}
        if "conditions" in given:
            given["conditions"] = submitted_conditions(current["conditions"], given["conditions"])
        definition = rule_definition({**current, **given})
        if definition == current:
            return None
        if definition["conditions"] != current["conditions"]:
            compile_rule(definition)
        if definition["name"] != current["name"]:
            unique_rule_name(conn, ctx, definition["name"], target["rule_id"])
        fields = rule_rows(current, definition)
        reason = reset_reason(previous, definition)
        if reason in RESET_WARNINGS:
            fields.append(row("Warning", "warning", text=RESET_WARNINGS[reason]))
        return Draft(
            target=rule_target(previous),
            fields=fields,
            expected_revision=str(previous["revision"]),
            payload=definition,
            before=current,
            unchanged_fields=rule_unchanged(current, definition),
        )

    def execute(self, request, ctx, item):
        from fastapi import Response

        from keep.correlation.models import Replace
        from keep.correlation.routes import replace_rule

        body = Replace.model_validate(
            {
                "command_id": item["command_id"],
                "expected_revision": item["expected_revision"],
                **item["payload"],
            }
        )
        replace_rule(ctx.tenant_id, item["target"]["id"], body, request, Response())

    def unchanged_note(self, count):
        return f"{plural(count, 'rule')} already set that way {_was(count)} left out."

    def inverse(self, item):
        return {"kind": "rule.edit", "args": {"rule_id": item["target"]["id"], **item["before"]}}


class RuleToggle(RuleOperation):
    on = True
    Args = RuleIdsArgs

    def targets(self, args):
        return [{"rule_id": rule_id} for rule_id in args.rule_ids]

    def title(self, conn, ctx, args, count):
        verb = "Turn on" if self.on else "Turn off"
        if count == 1:
            name = _rule_name(conn, ctx, args.rule_ids[0])
            return f"{verb} {quoted(name)}" if name else f"{verb} a rule"
        return f"{verb} {plural(count, 'rule')}"

    def preview(self, conn, ctx, target):
        rule = _rule(conn, ctx, target["rule_id"])
        if rule["enabled"] == self.on:
            return None
        return Draft(
            target=rule_target(rule),
            fields=[row("Turned on", "text", old=yes_no(not self.on), new=yes_no(self.on))],
            expected_revision=str(rule["revision"]),
            payload={},
        )

    def execute(self, request, ctx, item):
        from fastapi import Response

        from keep.correlation.routes import disable, enable
        from keep.models import Command

        body = Command(command_id=item["command_id"], expected_revision=item["expected_revision"])
        handler = enable if self.on else disable
        handler(ctx.tenant_id, item["target"]["id"], body, request, Response())

    def unchanged_note(self, count):
        state = "on" if self.on else "off"
        return f"{plural(count, 'rule')} already turned {state} {_was(count)} left out."

    def inverse(self, item):
        other = "rule.disable" if self.on else "rule.enable"
        return {"kind": other, "args": {"rule_id": item["target"]["id"]}}


@register
class RuleEnable(RuleToggle):
    kind = "rule.enable"
    icon = "power"
    tool = "propose_rule_enable"
    description = (
        "Prepare turning correlation rules on: they act on alerts that arrive from then "
        "on. Nothing changes until the user approves."
    )
    on = True


@register
class RuleDisable(RuleToggle):
    kind = "rule.disable"
    icon = "power"
    tool = "propose_rule_disable"
    description = (
        "Prepare turning correlation rules off: they stop opening and adding to incidents; "
        "existing incidents stay. Nothing changes until the user approves."
    )
    on = False
