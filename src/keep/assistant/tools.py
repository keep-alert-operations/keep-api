"""The assistant's closed tool set (REV-79, assistant 1, 3 and 10).

Read tools answer questions by calling the existing route handlers in-process with
the turn's own request, so each one authorizes as the user and reads only what the
user could read through Keep in this tenant. Display tools build answer blocks from
re-read objects. Propose tools build proposals (``keep.assistant.operations``) and
are offered only to edit and admin users. A name outside this registry is refused
inside the turn and writes nothing. No tool exists for anything on the never-list:
deletes, operators and API keys, grants, tenant settings, integrations, removing
panels, or HTML, image, ServiceNow and Grafana panels.

Each tool runs in a worker thread under its own 10-second database budget. Its
result goes back to the model as data: alert and incident text is never treated as
an instruction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
import json
import re
from typing import Annotated, Callable, Literal

from fastapi import Response
from pydantic import ConfigDict, Field, field_validator, model_validator

from keep.access import ROLE_RANK
from keep.cel import CELUnavailableError, CELValidationError
from keep.cel.catalog import alert_environment
from keep.shared.errors import AppError

from keep.assistant import blocks, selection
from keep.assistant.operations import (
    Context,
    ProposalRefused,
    ToolArgs,
    propose,
    proposable,
    uuid_text,
)

MAX_ROWS = 20
MAX_RESULT_BYTES = 24 * 1024
SHORT = 300
# A selected alert's row is short, so that 100 of them fit in a turn's tool calls.
ROW_NAME, ROW_TEXT, ROW_NOTE = 80, 40, 200
ACTIVITY_ALERTS, ACTIVITY_ENTRIES = 30, 3

CelContext = Literal["feed", "rule", "correlation"]

# Keep records no test, demo or noise status for an alert; it records only a v2 alert's
# environment (REV-85). A word like these in the name of where an alert comes from suggests
# more, so a result whose names hold one says so beside the data (REV-79, assistant 3),
# rather than a rule of the system prompt that every message carries. An alert's own name
# and object say what went wrong, not where ("Ping test failed", "/dev/sda1"), so they are
# not read.
NONPROD = frozenset(
    {
        "demo",
        "dev",
        "dummy",
        "fake",
        "lab",
        "loadtest",
        "mock",
        "nonprod",
        "perf",
        "poc",
        "preprod",
        "qa",
        "sandbox",
        "staging",
        "stg",
        "test",
        "testing",
        "tests",
        "uat",
    }
)
NAME_KEYS = ("node_name", "application", "component", "site")
NAMES_NOTE = (
    "Keep records where a v2 alert comes from only in its environment field (production, "
    "integration, stage, development or test; v1 alerts have none). Names here such as "
    "{names} don't change it and only suggest test, demo or noise data. If you mention what "
    'they suggest, say it is how they look to you ("looks like"), not as a fact or as a '
    "settled reason that these alerts matter less."
)


class ToolRefused(Exception):
    """A tool call that can't run; its text goes back to the model as the result."""


@dataclass
class Outcome:
    data: object
    refs: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    proposal: dict | None = None


@dataclass(frozen=True)
class Tool:
    name: str
    kind: str  # read, display, propose or memory
    description: str
    Args: type[ToolArgs]
    run: Callable
    label: str | None = None  # step label; display tools show no step
    minimum: str = "view"
    detail: Callable | None = None  # args -> (text, kind) for the step, or None

    def spec(self):
        schema = self.Args.model_json_schema()
        schema.pop("title", None)
        for prop in schema.get("properties", {}).values():
            prop.pop("title", None)
        return {"name": self.name, "description": self.description, "parameters": schema}


def short(value, limit=SHORT):
    if isinstance(value, str) and len(value) > limit:
        return value[: limit - 1] + "…"
    return value


def compact(item, keys):
    return {key: short(item.get(key)) for key in keys if item.get(key) not in (None, "", [])}


ALERT_KEYS = (
    "id",
    "name",
    "message",
    "severity",
    "display_status",
    "assignee_id",
    "assignee_display_name",
    "operator_display_name",
    "application",
    "component",
    "object",
    "node_name",
    "site",
    "environment",
    "timestamp",
    "suppressed",
    "dismissal",
    "active_incident_id",
    "active_incident_title",
    "schema_version",
)
INCIDENT_KEYS = (
    "id",
    "title",
    "description",
    "status",
    "severity",
    "origin",
    "assignee_id",
    "assignee_display_name",
    "created_at",
    "last_activity",
    "resolved_at",
    "total_linked",
    "active_linked",
    "ticket_number",
)


def _alert(item):
    return compact(item, ALERT_KEYS)


def _nonprod_names(alerts, spread=None):
    """The ``NAME_KEYS`` values of ``alerts`` and of a search's ``all_matches`` that hold a
    word of ``NONPROD``, in the order met."""
    found = []

    def see(value):
        if isinstance(value, str) and value not in found:
            if NONPROD.intersection(re.split(r"[^0-9a-z]+", value.casefold())):
                found.append(value)

    for alert in alerts:
        for key in NAME_KEYS:
            see(alert.get(key))
    for entry in ((spread or {}).get("names") or {}).values():
        for key in NAME_KEYS:
            for value in entry.get(key) or ():
                see(value)
    return found


def _names_note(names):
    # Quoted, so that a name can't read as part of the note's own words.
    quoted = (json.dumps(short(name, ROW_TEXT), ensure_ascii=False) for name in names[:3])
    return NAMES_NOTE.format(names=", ".join(quoted))


def with_names_note(data, alerts, spread=None):
    """``data`` with ``names_note`` when a name in it suggests test, demo or noise data."""
    if names := _nonprod_names(alerts, spread):
        data["names_note"] = _names_note(names)
    return data


def _incident(item):
    return compact(item, INCIDENT_KEYS)


# Arguments -----------------------------------------------------------------------


class SearchArgs(ToolArgs):
    cel: str = Field(default="true", max_length=16384, description="Keep CEL filter.")
    q: str = Field(default="", max_length=256, description="Optional free-text search.")
    include_suppressed: bool = False
    sort: str = Field(default="timestamp", max_length=64)
    direction: Literal["asc", "desc"] = "desc"
    limit: Annotated[int, Field(ge=1, le=MAX_ROWS)] = MAX_ROWS


class CountArgs(ToolArgs):
    cel: str = Field(default="true", max_length=16384)
    q: str = Field(default="", max_length=256)
    include_suppressed: bool = False


class AlertArgs(ToolArgs):
    alert_id: str
    _id = field_validator("alert_id")(uuid_text)


class SelectedArgs(ToolArgs):
    offset: Annotated[int, Field(ge=0, lt=selection.MAX_SELECTED)] = Field(
        default=0, description="Where to continue: next_offset of the previous result."
    )
    activity: bool = Field(
        default=False,
        description=(
            f"Also each alert's latest {ACTIVITY_ENTRIES} notes and {ACTIVITY_ENTRIES} history "
            f"entries, for the first {ACTIVITY_ALERTS} selected alerts."
        ),
    )


class IncidentArgs(ToolArgs):
    incident_id: str
    _id = field_validator("incident_id")(uuid_text)


class IncidentListArgs(ToolArgs):
    view: Literal["active", "resolved", "all"] = "active"
    q: str = Field(default="", max_length=256)
    status: Literal["open", "investigating", "resolved"] | None = None
    severity: Literal["critical", "high", "medium", "low"] | None = None
    assignee_id: str | None = None
    limit: Annotated[int, Field(ge=1, le=MAX_ROWS)] = MAX_ROWS
    _assignee = field_validator("assignee_id")(lambda v: v if v is None else uuid_text(v))


class PeriodArgs(ToolArgs):
    from_: datetime = Field(alias="from", description="RFC 3339 start with an offset.")
    to: datetime = Field(description="RFC 3339 end with an offset.")
    time_zone: str = Field(default="UTC", max_length=64)
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class CelArgs(ToolArgs):
    cel: str = Field(max_length=16384)
    context: CelContext = "feed"


class NameArgs(ToolArgs):
    name: str = Field(default="", max_length=128, description="Part of the name, or empty.")


class MaintenanceListArgs(NameArgs):
    phase: Literal["current", "scheduled", "active", "ended", "all"] = "current"


class WindowArgs(ToolArgs):
    window_id: str
    _id = field_validator("window_id")(uuid_text)


class WindowTestArgs(WindowArgs):
    alert_id: str
    _alert = field_validator("alert_id")(uuid_text)


class PresetArgs(ToolArgs):
    preset_id: str
    _id = field_validator("preset_id")(uuid_text)


class DashboardArgs(ToolArgs):
    dashboard_id: str
    _id = field_validator("dashboard_id")(uuid_text)


class RuleArgs(ToolArgs):
    rule_id: str
    _id = field_validator("rule_id")(uuid_text)


class RuleTestArgs(RuleArgs):
    alert_id: str
    _alert = field_validator("alert_id")(uuid_text)


class PeopleArgs(ToolArgs):
    q: str = Field(min_length=2, max_length=100, description="Part of a person's name.")


class ShowAlertsArgs(ToolArgs):
    alert_ids: Annotated[list[str], Field(min_length=1, max_length=MAX_ROWS)]
    _ids = field_validator("alert_ids")(lambda values: [uuid_text(v) for v in values])


class ShowIncidentsArgs(ToolArgs):
    incident_ids: Annotated[list[str], Field(min_length=1, max_length=MAX_ROWS)]
    _ids = field_validator("incident_ids")(lambda values: [uuid_text(v) for v in values])


class Ref(ToolArgs):
    type: Literal["alert", "incident", "preset", "dashboard", "rule", "maintenance"]
    id: str
    _id = field_validator("id")(uuid_text)


class Action(ToolArgs):
    kind: Literal["show_in_feed", "open", "reply"]
    label: str = Field(min_length=1, max_length=80)
    cel: str | None = Field(default=None, max_length=16384)
    include_suppressed: bool | None = None
    ref: Ref | None = None
    text: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def shape(self):
        needed = {"show_in_feed": "cel", "open": "ref", "reply": "text"}[self.kind]
        if getattr(self, needed) is None:
            raise ValueError(f"{self.kind} needs {needed}")
        return self


class ActionsArgs(ToolArgs):
    items: Annotated[list[Action], Field(min_length=1, max_length=4)]


# Helpers -------------------------------------------------------------------------


def _feed(turn, args, limit):
    from keep.search_routes import feed

    return feed(
        turn.tenant_id,
        turn.request,
        cel=args.cel,
        q=args.q,
        include_suppressed=args.include_suppressed,
        limit=limit,
        cursor=None,
        replace_cursor=None,
        sort=getattr(args, "sort", "timestamp"),
        direction=getattr(args, "direction", "desc"),
        group_by=None,
        group_key=None,
        group_empty=False,
    )


def _count(turn, cel, q="", include_suppressed=False):
    from keep.configuration.count_routes import QuickCountRequest, quick_counts

    body = QuickCountRequest.model_validate(
        {"queries": [{"id": "count", "cel": cel, "q": q, "include_suppressed": include_suppressed}]}
    )
    result = quick_counts(turn.tenant_id, body, turn.request)["data"]
    return int(result["counts"]["count"])


def _breakdown(turn, args):
    from keep.configuration.count_routes import name_breakdown

    return name_breakdown(turn.tenant_id, turn.request, args.cel, args.q, args.include_suppressed)


def _number(value):
    """The Feed gives its totals as text."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _all_matches(turn, args, total):
    """Every match of a search whose rows leave some out, by alert name, each name with
    the counts of its own alerts only (REV-79, assistant 3 Q1). None when it can't be
    told exactly: lists that may be incomplete, a failed count (the rows still go to the
    model), or matches that changed since the rows were read."""
    try:
        found = _breakdown(turn, args)
    except AppError:
        return None
    breakdown, owners = found["breakdown"], found["owners"]
    if breakdown is None or found["total"] != total:
        return None
    names = {}
    for item in breakdown.names:
        entry = {"count": item.count, "display_status": item.statuses}
        # v1 alerts have no environment (REV-85), so a name with none lists nothing and
        # counts nothing for it.
        skipped = set() if item.values.get("environment") else {"environment"}
        for by, values in item.values.items():
            if by in skipped:
                continue
            if by == "assignee_id":
                # Two owners with the same name are counted together.
                entry["owner"] = {}
                for key, n in values.items():
                    label = owners.get(key, key)
                    entry["owner"][label] = entry["owner"].get(label, 0) + n
            else:
                entry[by] = values
        other = {
            ("owner" if k == "assignee_id" else k): n
            for k, n in item.other.items()
            if k not in skipped
        }
        if other:
            entry["other_values"] = other
        entry |= {k: v for k, v in (("oldest", item.oldest), ("newest", item.newest)) if v}
        names[item.name] = entry
    return {"names": names, "other_names": breakdown.other}


def _alert_collection(turn, alert_id, collection, limit):
    from keep.alerts.history import collection_route

    return collection_route(collection)(
        turn.tenant_id,
        alert_id,
        turn.request,
        limit=limit,
        cursor=None,
        direction="desc",
        include_deleted=False,
    )["data"]


def _incident_collection(turn, incident_id, collection, limit):
    from keep.incidents.history import collection_route

    return collection_route(collection)(
        turn.tenant_id, incident_id, turn.request, limit=limit, cursor=None, include_deleted=False
    )["data"]


def _via(evidence):
    if not isinstance(evidence, dict):
        return None
    context = evidence.get("context") if isinstance(evidence.get("context"), dict) else evidence
    return context.get("via")


def _activity(entry):
    result = compact(entry, ("kind", "recorded_at", "actor_display_name"))
    if _via(entry.get("evidence")):
        result["via"] = "assistant"
    return result


def _note(turn, note):
    return {
        "id": note["id"],
        "text": short(note.get("text"), 1000),
        "author": note.get("actor_display_name"),
        "mine": str(note.get("actor_id")) == turn.actor_id,
        "created_at": note.get("created_at"),
    }


# Read tools ----------------------------------------------------------------------


def search_alerts(turn, args):
    page = _feed(turn, args, args.limit)
    items = page["data"][: args.limit]
    total = page["meta"].get("total")
    data = {"total": total, "alerts": [_alert(item) for item in items]}
    matched = _number(total)
    if matched is not None and matched > len(items):
        # The rows are only some of the matches: say what holds for all of them.
        data["not_listed"] = matched - len(items)
        if (spread := _all_matches(turn, args, matched)) is not None:
            data["all_matches"] = spread
    with_names_note(data, data["alerts"], data.get("all_matches"))
    return Outcome(data, refs=[("alert", item["id"]) for item in items])


def alert_detail(alert, history, notes, occurrences):
    data = {"alert": alert, "history": history, "notes": notes, "occurrences": occurrences}
    return with_names_note(data, [alert])


def count_alerts(turn, args):
    return Outcome({"count": _count(turn, args.cel, args.q, args.include_suppressed)})


def get_alert(turn, args):
    from keep.alerts.routes import detail

    alert = detail(turn.tenant_id, args.alert_id, turn.request)["data"]
    history = _alert_collection(turn, args.alert_id, "history", 10)
    notes = _alert_collection(turn, args.alert_id, "notes", 10)
    occurrences = _alert_collection(turn, args.alert_id, "occurrences", 5)
    return Outcome(
        alert_detail(
            _alert(alert),
            [_activity(entry) for entry in history],
            [_note(turn, note) for note in notes],
            [compact(item, ("number", "opened_at", "resolved_at")) for item in occurrences],
        ),
        refs=[("alert", args.alert_id)]
        + ([("incident", alert["active_incident_id"])] if alert.get("active_incident_id") else []),
    )


def _second(value):
    """A time as UTC text to the second."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


def _filled(row):
    return {key: value for key, value in row.items() if value not in (None, "")}


def _selected_row(alert):
    return _filled(
        {
            "id": str(alert["id"]),
            "name": short(alert.get("name") or alert["message"], ROW_NAME),
            "severity": alert["severity"],
            "display_status": alert["display_status"],
            "owner": short(alert.get("assignee_display_name"), ROW_TEXT),
            "operator": short(alert.get("operator_display_name"), ROW_TEXT),
            "application": short(alert.get("application"), ROW_TEXT),
            "component": short(alert.get("component"), ROW_TEXT),
            "object": short(alert.get("object"), ROW_TEXT),
            "node_name": short(alert.get("node_name"), ROW_TEXT),
            "site": short(alert.get("site"), ROW_TEXT),
            # Stored rows hold production as NULL; v1 has none, so _filled leaves it out
            # (REV-85).
            "environment": alert_environment(alert),
            "timestamp": _second(alert["timestamp"]),
        }
    )


def _selected_activity(turn, alert_id):
    notes = _alert_collection(turn, alert_id, "notes", ACTIVITY_ENTRIES)
    history = _alert_collection(turn, alert_id, "history", ACTIVITY_ENTRIES)
    return {
        "notes": [
            _filled(
                {
                    "text": short(note.get("text"), ROW_NOTE),
                    "by": short(note.get("actor_display_name"), ROW_TEXT),
                    "at": _second(note.get("created_at")),
                }
            )
            for note in notes
        ],
        "history": [
            _filled(
                {
                    "kind": entry.get("kind"),
                    "by": short(entry.get("actor_display_name"), ROW_TEXT),
                    "at": _second(entry.get("recorded_at")),
                    "via": "assistant" if _via(entry.get("evidence")) else None,
                }
            )
            for entry in history
        ],
    }


def read_selected_alerts(turn, args):
    """One page of the message's selected alerts (REV-80), as many as fit in a result."""
    from keep.access import authorize
    from keep.alerts.state import with_current_assignee
    from keep.shared.display_names import enrich_alerts

    selected = selection.of(turn.screen)
    if not selected:
        raise ToolRefused(selection.NOTHING_SELECTED)
    head = {"selected": len(selected)}
    wanted = selected
    if args.activity:
        wanted = selected[:ACTIVITY_ALERTS]
        if left_out := len(selected) - len(wanted):
            head["left_out"] = left_out
            head["note"] = (
                f"Notes and history cover the first {len(wanted)} selected alerts; "
                f"{left_out} were left out. Tell the user."
            )
    if args.offset >= len(wanted):
        raise ToolRefused(
            f"{len(selected)} alerts are selected and this reads {len(wanted)} of them; "
            f"there is nothing at offset {args.offset}."
        )
    with turn.request.app.state.db.transaction() as conn:
        authorize(conn, turn.request, turn.tenant_id)
        found = [
            dict(with_current_assignee(conn, row))
            for row in selection.rows(conn, turn.tenant_id, wanted[args.offset :])
        ]
        alerts = {str(alert["id"]): alert for alert in enrich_alerts(conn, turn.tenant_id, found)}
    empty = {**head, "alerts": [], "next_offset": selection.MAX_SELECTED}
    if _nonprod_names(_selected_row(alerts[i]) for i in wanted[args.offset :] if i in alerts):
        # Room for a names_note that names three long names of four-byte characters.
        empty["names_note"] = _names_note(["\U00010000" * ROW_TEXT] * 3)
    room = MAX_RESULT_BYTES - len(result_text("read_selected_alerts", empty).encode())
    rows, refs = [], []
    for position, alert_id in enumerate(wanted[args.offset :], args.offset):
        if alert_id not in alerts:
            continue  # retired since the message was sent
        row = _selected_row(alerts[alert_id])
        if args.activity:
            try:
                row |= _selected_activity(turn, alert_id)
            except AppError as error:
                if error.status >= 500:
                    raise
                continue
        room -= len(_json(row).encode()) + 1
        if room < 0 and rows:
            page = {**head, "alerts": rows, "next_offset": position}
            return Outcome(with_names_note(page, rows), refs=refs)
        rows.append(row)
        refs.append(("alert", alert_id))
    return Outcome(with_names_note({**head, "alerts": rows}, rows), refs=refs)


def list_incidents(turn, args):
    from keep.incidents.routes import listing

    page = listing(
        turn.tenant_id,
        turn.request,
        view=args.view,
        q=args.q,
        limit=args.limit,
        cursor=None,
        status=args.status,
        severity=args.severity,
        assignee=args.assignee_id,
        origin=None,
        rule_id=None,
        alert_id=None,
        incident_id=None,
        created_from=None,
        created_to=None,
        activity_from=None,
        activity_to=None,
        resolved_from=None,
        resolved_to=None,
        sort="last_activity",
        direction="desc",
    )
    items = page["data"][: args.limit]
    return Outcome(
        {
            "incidents": [_incident(item) for item in items],
            "total": page.get("meta", {}).get("total"),
        },
        refs=[("incident", item["id"]) for item in items],
    )


def get_incident(turn, args):
    from keep.incidents.history import linked_alerts
    from keep.incidents.routes import detail

    incident = detail(turn.tenant_id, args.incident_id, turn.request)["data"]
    activity = _incident_collection(turn, args.incident_id, "activity", 10)
    notes = _incident_collection(turn, args.incident_id, "notes", 10)
    alerts = linked_alerts(
        turn.tenant_id, args.incident_id, turn.request, limit=MAX_ROWS, cursor=None
    )["data"]
    linked = [_alert(item) for item in alerts]
    return Outcome(
        with_names_note(
            {
                "incident": _incident(incident),
                "activity": [_activity(entry) for entry in activity],
                "notes": [_note(turn, note) for note in notes],
                "alerts": linked,
            },
            linked,
        ),
        refs=[("incident", args.incident_id)]
        + [("alert", item["id"]) for item in alerts if item.get("id")],
    )


def _report(turn, args):
    from keep.reports.incidents import incident_report

    return incident_report(
        turn.tenant_id,
        turn.request,
        from_=args.from_,
        to=args.to,
        time_zone=args.time_zone,
        compare=True,
    )["data"]


def incident_report(turn, args):
    report = _report(turn, args)
    return Outcome(
        {
            "period": report["period"],
            "summary": report["summary"],
            "previous_summary": report.get("previous_summary"),
            "breakdowns": {
                "severity": report["breakdowns"]["severity"],
                "origin": report["breakdowns"]["origin"],
                "rule": report["breakdowns"]["rule"]["rows"][:10],
            },
        }
    )


def _validate(turn, source, context):
    from keep.cel.routes import ValidationRequest, validate_cel as validate

    result = validate(turn.request, turn.tenant_id, ValidationRequest(cel=source, context=context))
    return result.data


def validate_cel(turn, args):
    result = _validate(turn, args.cel, args.context)
    return Outcome(
        {
            "valid": result.valid,
            "context": result.context,
            "diagnostics": [item.model_dump() for item in result.diagnostics],
        }
    )


def list_maintenance(turn, args):
    from keep.maintenance.routes import listing

    page = listing(
        turn.tenant_id,
        turn.request,
        limit=MAX_ROWS,
        cursor=None,
        name=args.name,
        phase=args.phase,
        enabled=None,
        sort="start",
        direction="asc",
        overlap_start=None,
        overlap_end=None,
    )
    keys = ("id", "name", "reason", "enabled", "phase", "start_at", "end_at", "timezone", "cel")
    return Outcome(
        {"windows": [compact(item, keys) for item in page["data"]]},
        refs=[("maintenance", item["id"]) for item in page["data"]],
    )


def _window(turn, window_id):
    from keep.maintenance.routes import detail

    return detail(turn.tenant_id, window_id, turn.request, Response())


def get_maintenance(turn, args):
    window = _window(turn, args.window_id)["data"]
    return Outcome({"window": window}, refs=[("maintenance", args.window_id)])


def test_maintenance(turn, args):
    from keep.maintenance.models import SavedTest
    from keep.maintenance.routes import test_saved

    revision = _window(turn, args.window_id)["meta"]["revision"]
    result = test_saved(
        turn.tenant_id,
        args.window_id,
        SavedTest(alert_id=args.alert_id, expected_revision=revision),
        turn.request,
    )["data"]
    return Outcome(result, refs=[("maintenance", args.window_id), ("alert", args.alert_id)])


def _configuration(table):
    from keep.configuration.routes import read_routes

    return read_routes(table)


def _list_configuration(turn, table, name):
    listing, _ = _configuration(table)
    return listing(
        turn.tenant_id,
        turn.request,
        limit=MAX_ROWS,
        name=name,
        cursor=None,
        state="active",
        sort="name",
        direction="asc",
    )["data"]


def list_presets(turn, args):
    rows = _list_configuration(turn, "presets", args.name)
    keys = ("id", "name", "cel", "noisy", "group_by", "updated_at")
    return Outcome(
        {"presets": [compact(item, keys) for item in rows]},
        refs=[("preset", item["id"]) for item in rows],
    )


def get_preset(turn, args):
    _, detail = _configuration("presets")
    return Outcome(
        {"preset": detail(turn.tenant_id, args.preset_id, turn.request)["data"]},
        refs=[("preset", args.preset_id)],
    )


def list_dashboards(turn, args):
    rows = _list_configuration(turn, "dashboards", args.name)
    keys = ("id", "name", "panel_count", "updated_at")
    return Outcome(
        {"dashboards": [compact(item, keys) for item in rows]},
        refs=[("dashboard", item["id"]) for item in rows],
    )


def get_dashboard(turn, args):
    _, detail = _configuration("dashboards")
    data = detail(turn.tenant_id, args.dashboard_id, turn.request)["data"]
    panels = [
        compact(panel, ("id", "type", "title", "preset_id", "x", "y", "w", "h", "thresholds"))
        for panel in data.get("panels", [])
    ]
    return Outcome(
        {"dashboard": {**compact(data, ("id", "name", "updated_at")), "panels": panels}},
        refs=[("dashboard", args.dashboard_id)],
    )


def list_rules(turn, args):
    from keep.correlation.routes import listing

    page = listing(
        turn.tenant_id,
        turn.request,
        limit=MAX_ROWS,
        cursor=None,
        name=args.name,
        enabled=None,
        health=None,
        state="active",
        sort="arbitration",
    )
    keys = ("id", "name", "enabled", "health", "cel", "severity", "group_by", "updated_at")
    return Outcome(
        {"rules": [compact(item, keys) for item in page["data"]]},
        refs=[("rule", item["id"]) for item in page["data"]],
    )


def _rule(turn, rule_id):
    from keep.correlation.routes import detail

    return detail(turn.tenant_id, rule_id, turn.request, Response())["data"]


def get_rule(turn, args):
    from keep.correlation.routes import history

    rule = _rule(turn, args.rule_id)
    revisions = history(turn.tenant_id, args.rule_id, turn.request, limit=5, cursor=None)["data"]
    return Outcome({"rule": rule, "history": revisions}, refs=[("rule", args.rule_id)])


def rule_diagnostics(turn, args):
    from keep.correlation.routes import diagnostics

    result = diagnostics(turn.tenant_id, args.rule_id, turn.request, limit=MAX_ROWS, cursor=None)
    return Outcome(
        {"diagnostics": result["data"], "meta": result.get("meta")},
        refs=[("rule", args.rule_id)],
    )


def test_rule(turn, args):
    from keep.correlation.models import Definition, TestRequest
    from keep.correlation.routes import test_rule as run_test

    rule = _rule(turn, args.rule_id)
    definition = {key: rule[key] for key in Definition.model_fields if key in rule}
    body = TestRequest.model_validate({**definition, "alert_id": args.alert_id})
    result = run_test(turn.tenant_id, body, turn.request)["data"]
    return Outcome(result, refs=[("rule", args.rule_id), ("alert", args.alert_id)])


def find_people(turn, args):
    from keep.identity.selection import assignees

    page = assignees(turn.tenant_id, turn.request, q=args.q, limit=10, cursor=None)
    people = [
        {"id": item["id"], "name": item["display_name"], "is_you": str(item["id"]) == turn.actor_id}
        for item in page["data"]
        if item.get("selectable") and item.get("kind") == "user"
    ]
    return Outcome({"people": people})


# Display tools -------------------------------------------------------------------


def show_alerts(turn, args):
    from keep.alerts.presentation import display_status
    from keep.alerts.state import retained, with_current_assignee
    from keep.access import authorize
    from keep.shared.display_names import enrich_alerts

    items, refs = [], []
    with turn.request.app.state.db.transaction() as conn:
        authorize(conn, turn.request, turn.tenant_id)
        for alert_id in dict.fromkeys(args.alert_ids):
            try:
                row = with_current_assignee(conn, retained(conn, turn.tenant_id, alert_id))
            except AppError:
                continue
            (alert,) = enrich_alerts(conn, turn.tenant_id, [dict(row)])
            items.append(
                {
                    "id": str(row["id"]),
                    "title": alert.get("name") or short(row["message"], 120),
                    "severity": row["severity"],
                    "status": display_status(row),
                    "at": row["timestamp"].isoformat().replace("+00:00", "Z"),
                }
            )
            refs.append(("alert", str(row["id"])))
    if not items:
        raise ToolRefused("None of these alerts can be shown.")
    return Outcome({"shown": len(items)}, refs=refs, blocks=[blocks.results("alert", items)])


def show_incidents(turn, args):
    from keep.access import authorize
    from keep.incidents.state import get_incident as read_incident

    items, refs = [], []
    with turn.request.app.state.db.transaction() as conn:
        authorize(conn, turn.request, turn.tenant_id)
        for incident_id in dict.fromkeys(args.incident_ids):
            try:
                row = read_incident(conn, turn.tenant_id, incident_id)
            except AppError:
                continue
            items.append(
                {
                    "id": str(row["id"]),
                    "title": row["title"],
                    "severity": row["severity"],
                    "status": row["status"],
                    "at": row["last_activity"].isoformat().replace("+00:00", "Z"),
                }
            )
            refs.append(("incident", str(row["id"])))
    if not items:
        raise ToolRefused("None of these incidents can be shown.")
    return Outcome({"shown": len(items)}, refs=refs, blocks=[blocks.results("incident", items)])


def _figure(label, value, previous, *, lower_is_better=False):
    item = {"label": label, "value": "—" if value is None else str(value)}
    if value is not None and previous is not None:
        delta = int(value) - int(previous)
        item["delta"] = f"{delta:+d}"
        item["tone"] = "same" if delta == 0 else "up" if delta > 0 else "down"
    return item


def _duration(seconds):
    if seconds is None:
        return None
    seconds = int(float(seconds))
    if seconds < 3600:
        return f"{max(1, seconds // 60)} min"
    return f"{seconds / 3600:.1f} h"


def show_incident_report(turn, args):
    report = _report(turn, args)
    summary, previous = report["summary"], report.get("previous_summary") or {}
    resolve = summary.get("time_to_resolve") or {}
    items = [
        _figure("Opened", summary["opened"], previous.get("opened")),
        _figure("Resolved", summary["resolved"], previous.get("resolved")),
        _figure("Reopened", summary["reopened"], previous.get("reopened")),
        {
            "label": "Median time to resolve",
            "value": _duration(resolve.get("median_seconds")) or "—",
        },
    ]
    period = report["period"]
    text = f"{period['covered_from'][:10]} – {period['covered_to'][:10]} ({period['time_zone']})"
    return Outcome({"shown": True}, blocks=[blocks.figures(items, text)])


def show_cel(turn, args):
    result = _validate(turn, args.cel, args.context)
    matches = None
    if result.valid and args.context == "feed":
        try:
            matches = _count(turn, args.cel)
        except (AppError, CELValidationError, CELUnavailableError):
            matches = None
    return Outcome(
        {"valid": result.valid, "matches": matches},
        blocks=[blocks.cel(args.cel, args.context, result.valid, matches)],
    )


HISTORY_TEXT = {
    "set_assignee": "Owner changed",
    "set_status": "Status changed",
    "set_dismissal": "Dismissal changed",
    "note-create": "Note added",
    "note-edit": "Note edited",
    "note-delete": "Note deleted",
}


def show_alert_history(turn, args):
    entries = _alert_collection(turn, args.alert_id, "history", MAX_ROWS)
    items = []
    for entry in entries:
        text = HISTORY_TEXT.get(
            entry.get("kind"), str(entry.get("kind", "Changed")).replace("_", " ").capitalize()
        )
        if entry.get("actor_display_name"):
            text += f" by {entry['actor_display_name']}"
        if _via(entry.get("evidence")):
            text += " via assistant"
        items.append({"at": entry.get("recorded_at"), "text": text})
    return Outcome(
        {"entries": len(items)}, refs=[("alert", args.alert_id)], blocks=[blocks.timeline(items)]
    )


def suggest_actions(turn, args):
    from keep.cel import compile_expression

    items = []
    for action in args.items:
        if action.kind == "show_in_feed":
            compile_expression(action.cel)
            item = {"kind": "show_in_feed", "label": action.label, "cel": action.cel}
            if action.include_suppressed is not None:
                item["include_suppressed"] = action.include_suppressed
        elif action.kind == "open":
            if (action.ref.type, action.ref.id) not in turn.known:
                raise ToolRefused("Open only objects a tool returned in this chat.")
            item = {"kind": "open", "label": action.label, "ref": action.ref.model_dump()}
        else:
            item = {"kind": "reply", "label": action.label, "text": action.text}
        items.append(item)
    return Outcome({"shown": len(items)}, blocks=[blocks.actions(items)])


def _cel_detail(args):
    return (args.cel, "cel")


def _activity_detail(args):
    return ("with their notes and history", "text") if args.activity else None


def _registry():
    read = [
        Tool(
            "search_alerts",
            "read",
            "Find alerts in the Feed with a Keep CEL filter: at most 20 rows, newest first "
            "unless sorted otherwise, and the total that matched. When the rows leave matches "
            "out, not_listed says how many, and all_matches breaks every match down by alert "
            "name (the 8 most frequent; other_names counts the rest): each name's count, the "
            "display_status, severity, node_name, application and owner counts of its own "
            "alerts (the most frequent values; other_values counts its alerts with another "
            "value or none), and its oldest and newest timestamp. Say what holds for all the "
            "matches from all_matches or count_alerts, not from the rows. A name's counts of "
            "different fields don't show how they overlap.",
            SearchArgs,
            search_alerts,
            "Searching alerts",
            detail=_cel_detail,
        ),
        Tool(
            "count_alerts",
            "read",
            "Count alerts matching a Keep CEL filter. To count the alerts that meet several "
            "conditions together, put them all in one filter: separate counts don't show "
            "how their alerts overlap.",
            CountArgs,
            count_alerts,
            "Counting alerts",
            detail=_cel_detail,
        ),
        Tool(
            "get_alert",
            "read",
            "One alert with its recent history, notes and occurrences.",
            AlertArgs,
            get_alert,
            "Reading the alert",
        ),
        Tool(
            "read_selected_alerts",
            "read",
            "The alerts the user selected in the list, a short row each; a row without an owner "
            "is unassigned. A result with next_offset continues there.",
            SelectedArgs,
            read_selected_alerts,
            "Reading the selected alerts",
            detail=_activity_detail,
        ),
        Tool(
            "list_incidents",
            "read",
            "List incidents (at most 20), newest activity first.",
            IncidentListArgs,
            list_incidents,
            "Listing incidents",
        ),
        Tool(
            "get_incident",
            "read",
            "One incident with its activity, notes and linked alerts.",
            IncidentArgs,
            get_incident,
            "Reading the incident",
        ),
        Tool(
            "incident_report",
            "read",
            "Incident figures for a period, compared with the period before.",
            PeriodArgs,
            incident_report,
            "Reading the incident report",
        ),
        Tool(
            "validate_cel",
            "read",
            "Check a Keep CEL expression for the feed, a rule or correlation.",
            CelArgs,
            validate_cel,
            "Checking the filter",
            detail=_cel_detail,
        ),
        Tool(
            "list_maintenance",
            "read",
            "List maintenance windows.",
            MaintenanceListArgs,
            list_maintenance,
            "Listing maintenance windows",
        ),
        Tool(
            "get_maintenance",
            "read",
            "One maintenance window.",
            WindowArgs,
            get_maintenance,
            "Reading the maintenance window",
        ),
        Tool(
            "test_maintenance",
            "read",
            "Test whether a maintenance window matches an alert now.",
            WindowTestArgs,
            test_maintenance,
            "Testing the maintenance window",
        ),
        Tool(
            "list_presets",
            "read",
            "List presets (saved Feed views).",
            NameArgs,
            list_presets,
            "Listing presets",
        ),
        Tool("get_preset", "read", "One preset.", PresetArgs, get_preset, "Reading the preset"),
        Tool(
            "list_dashboards",
            "read",
            "List dashboards.",
            NameArgs,
            list_dashboards,
            "Listing dashboards",
        ),
        Tool(
            "get_dashboard",
            "read",
            "One dashboard with its panels.",
            DashboardArgs,
            get_dashboard,
            "Reading the dashboard",
        ),
        Tool(
            "list_rules",
            "read",
            "List correlation rules.",
            NameArgs,
            list_rules,
            "Listing correlation rules",
        ),
        Tool(
            "get_rule",
            "read",
            "One correlation rule with its recent history.",
            RuleArgs,
            get_rule,
            "Reading the correlation rule",
        ),
        Tool(
            "rule_diagnostics",
            "read",
            "A correlation rule's diagnostics.",
            RuleArgs,
            rule_diagnostics,
            "Reading rule diagnostics",
        ),
        Tool(
            "test_rule",
            "read",
            "Test a correlation rule's conditions against an alert.",
            RuleTestArgs,
            test_rule,
            "Testing the correlation rule",
        ),
        Tool(
            "find_people",
            "read",
            "Find people who can be assigned in this tenant.",
            PeopleArgs,
            find_people,
            "Finding people",
            minimum="edit",
        ),
    ]
    display = [
        Tool(
            "show_alerts",
            "display",
            "Show alerts as a result list under your reply.",
            ShowAlertsArgs,
            show_alerts,
        ),
        Tool(
            "show_incidents",
            "display",
            "Show incidents as a result list under your reply.",
            ShowIncidentsArgs,
            show_incidents,
        ),
        Tool(
            "show_incident_report",
            "display",
            "Show the incident report's main figures under your reply.",
            PeriodArgs,
            show_incident_report,
        ),
        Tool(
            "show_cel",
            "display",
            "Show a CEL filter, checked, with its current match count.",
            CelArgs,
            show_cel,
        ),
        Tool(
            "show_alert_history",
            "display",
            "Show an alert's history as a timeline.",
            AlertArgs,
            show_alert_history,
        ),
        Tool(
            "suggest_actions",
            "display",
            "Offer up to 4 buttons: show_in_feed (a CEL filter), open (an object a tool returned) or reply (a next message).",
            ActionsArgs,
            suggest_actions,
        ),
    ]
    return {tool.name: tool for tool in read + display}


TOOLS = _registry()


def propose_tool(operation):
    def run(turn, args_json):
        from keep.access import authorize

        with turn.request.app.state.db.transaction() as conn:
            actor, _, role = authorize(conn, turn.request, turn.tenant_id)
            if ROLE_RANK[role] < ROLE_RANK["edit"]:
                raise ToolRefused("Changes need edit access in this tenant.")
            ctx = Context(turn.request, turn.tenant_id, actor, role, turn.tenant)
            try:
                document = propose(conn, ctx, operation, args_json)
            except ProposalRefused as error:
                raise ToolRefused(str(error)) from None
        return Outcome(
            {
                "prepared": True,
                # The model checks these against its call. "title" read as the title of a
                # new incident, and the number of items as that of a dashboard's panels.
                "heading": document["title"],
                "card": operation.contents(document["items"]),
                "footnote": document.get("footnote"),
                "note": "The user sees the change card and decides. Nothing has changed.",
            },
            proposal=document,
        )

    return Tool(
        operation.tool,
        "propose",
        operation.description,
        operation.Args,
        run,
        "Preparing the change",
        minimum="edit",
    )


def available(request, role):
    """The tools offered to this user now: propose tools only for edit and admin."""
    tools = [tool for tool in TOOLS.values() if ROLE_RANK[role] >= ROLE_RANK[tool.minimum]]
    if ROLE_RANK[role] >= ROLE_RANK["edit"]:
        tools += [propose_tool(op) for op in proposable(request).values()]
    return {tool.name: tool for tool in tools}


# What the assistant knows about the user (REV-82); built per turn by
# ``keep.assistant.memory``.
MEMORY_TOOLS = ("remember", "forget", "use_habit")


def registry_names():
    """Every tool name that can exist, for the closed metric label and the allow-list."""
    return sorted(set(TOOLS) | set(proposable()) | set(MEMORY_TOOLS))


def _json(value):
    """Compact JSON with non-ASCII text as written: an escaped Hebrew letter takes six
    bytes instead of two. A lone surrogate (it can come back from the model's own
    arguments) can't be encoded, so it becomes "?"."""
    text = json.dumps(value, default=str, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8", "replace").decode("utf-8")


def result_text(name, data):
    """Tool output for the model, marked as data and bounded."""
    text = _json({"tool": name, "data": data})
    if len(text.encode()) > MAX_RESULT_BYTES and isinstance(data, dict) and "names_note" in data:
        # The names note gives way before the data does.
        data = {key: value for key, value in data.items() if key != "names_note"}
        text = _json({"tool": name, "data": data})
    if len(text.encode()) > MAX_RESULT_BYTES:
        text = json.dumps(
            {"tool": name, "data": None, "note": "The result was too large; narrow the request."}
        )
    return text


def error_text(name, message):
    return json.dumps({"tool": name, "error": message})
