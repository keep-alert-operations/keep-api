"""Requirements: REV-79; assistant 3, 5, 6 and 7; incident operations 1, 2, 5, 6 and 15.

The twelve incident change operations without a database: tool arguments, titles,
inverses (Undo) and the preview rows that need no stored state.
"""

from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
from uuid import uuid4

import pytest

from keep.assistant import operations, tools
from keep.assistant.operations import ProposalRefused, reason_for, validated
from keep.assistant.operations import incidents as ops
from keep.shared.errors import AppError

ME = str(uuid4())
INCIDENT = str(uuid4())
OTHER = str(uuid4())
ALERT = str(uuid4())
SECOND = str(uuid4())
KINDS = {
    "incident.create": "propose_incident_create",
    "incident.edit": "propose_incident_edit",
    "incident.assign": "propose_incident_assign",
    "incident.investigate": "propose_incident_investigate",
    "incident.resolve": "propose_incident_resolve",
    "incident.reopen": "propose_incident_reopen",
    "incident.link_alerts": "propose_incident_link_alerts",
    "incident.unlink_alerts": "propose_incident_unlink_alerts",
    "incident.move_alerts": "propose_incident_move_alerts",
    "incident.note_add": "propose_incident_note_add",
    "incident.note_edit": "propose_incident_note_edit",
    "incident.ticket": "propose_incident_ticket",
}


def op(kind):
    return operations.load()[kind]


def args(kind, **values):
    return validated(op(kind), values)


class NoRows:
    """A connection on which every read finds nothing (titles fall back)."""

    def execute(self, *a, **k):
        return SimpleNamespace(fetchone=lambda: None, fetchall=lambda: [])


def ctx():
    return operations.Context(None, str(uuid4()), {"id": ME}, "edit", {"kind": "specific"})


def edit(**values):
    return SimpleNamespace(index=0, text=values.get("text"), severity=values.get("severity"))


# Registration and tools --------------------------------------------------------------


def test_twelve_incident_kinds_have_their_propose_tools():
    """Requirements: REV-79; assistant 3 (A13)."""
    registered = {
        kind: o.tool for kind, o in operations.load().items() if kind.startswith("incident.")
    }
    assert registered == KINDS
    assert set(KINDS.values()) <= set(tools.registry_names())
    for kind in KINDS:
        assert op(kind).icon in operations.ICONS and op(kind).target_type == "incident"


def test_viewers_get_no_incident_change_tools():
    """Requirements: REV-79; assistant 1 (A10)."""
    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                db=SimpleNamespace(transaction=lambda *a, **k: nullcontext(object())),
                settings=SimpleNamespace(alert_dismissal_enabled=True),
            )
        )
    )
    assert not [
        name
        for name in tools.available(request, "view")
        if "incident" in name and name.startswith("propose_")
    ]
    assert set(KINDS.values()) <= set(tools.available(request, "edit"))


# Arguments ---------------------------------------------------------------------------


def test_create_arguments_follow_the_create_command():
    """Requirements: REV-79; assistant 3; incident operations 1, 2 and 6."""
    created = args("incident.create", title="  Checkout slow  ", alert_ids=[ALERT, ALERT])
    assert created.title == "Checkout slow" and created.severity is None
    assert created.description == "" and created.alert_ids == [ALERT]
    for bad in (
        {"title": "Two\nlines", "severity": "high"},
        {"title": "", "severity": "high"},
        {"title": "x" * 201},
        {"title": "Slow", "severity": "urgent"},
        {"title": "Slow", "alert_ids": [str(uuid4()) for _ in range(101)]},
        {"title": "Slow", "alert_ids": ["not-a-uuid"]},
        {"title": "Slow", "description": "x" * 10001},
        {"title": "Slow", "status": "open"},
    ):
        with pytest.raises(ProposalRefused):
            validated(op("incident.create"), bad)


def test_edit_assign_move_note_and_ticket_arguments():
    """Requirements: REV-79; assistant 3; incident operations 2, 3, 6 and 15."""
    with pytest.raises(ProposalRefused):
        validated(op("incident.edit"), {"incident_id": INCIDENT})
    assert args("incident.edit", incident_id=INCIDENT, title=" New ").title == "New"
    assert args("incident.assign", incident_ids=[INCIDENT], assignee_id=None).assignee_id is None
    with pytest.raises(ProposalRefused):
        validated(op("incident.assign"), {"incident_ids": [INCIDENT]})  # null must be explicit
    with pytest.raises(ProposalRefused):
        validated(
            op("incident.move_alerts"),
            {"source_id": INCIDENT, "destination_id": INCIDENT, "alert_ids": [ALERT]},
        )
    with pytest.raises(ProposalRefused):
        validated(op("incident.note_add"), {"incident_ids": [INCIDENT], "text": "   "})
    assert args("incident.note_add", incident_ids=[INCIDENT], text=" Seen. ").text == "Seen."
    assert args("incident.ticket", incident_id=INCIDENT, number="inc0041235").number == "INC0041235"
    for bad in (
        {"incident_id": INCIDENT},
        {"incident_id": INCIDENT, "unlink": True, "number": "INC0041235"},
        {"incident_id": INCIDENT, "number": "12345"},
        {"incident_id": INCIDENT, "url": "ftp://example.com/x"},
        {"incident_id": INCIDENT, "url": "https://user:pw@example.com/x"},
    ):
        with pytest.raises(ProposalRefused):
            validated(op("incident.ticket"), bad)
    assert args("incident.ticket", incident_id=INCIDENT, unlink=True).unlink is True


# Titles ------------------------------------------------------------------------------


def test_titles_follow_the_mock():
    """Requirements: REV-79; assistant 5 (approved mock)."""
    conn, context = NoRows(), ctx()

    def title(kind, count=1, **values):
        return op(kind).title(conn, context, args(kind, **values), count)

    assert title("incident.create", title="Slow", severity="high") == "New incident"
    assert title("incident.edit", incident_id=INCIDENT, title="New") == "Edit incident"
    assert title("incident.assign", incident_ids=[INCIDENT], assignee_id=ME) == "Assign incident"
    assert title("incident.assign", 2, incident_ids=[INCIDENT, OTHER], assignee_id=None) == (
        "Unassign 2 incidents"
    )
    assert title("incident.investigate", incident_ids=[INCIDENT]) == "Change incident status"
    assert title("incident.resolve", incident_ids=[INCIDENT]) == "Resolve incident"
    assert title("incident.resolve", 2, incident_ids=[INCIDENT, OTHER]) == "Resolve 2 incidents"
    assert title("incident.reopen", incident_ids=[INCIDENT]) == "Reopen incident"
    assert title("incident.note_add", incident_ids=[INCIDENT], text="x") == "Add a note"
    assert title("incident.note_add", 3, incident_ids=[INCIDENT], text="x") == (
        "Add a note to 3 incidents"
    )
    note = {"incident_id": INCIDENT, "note_id": str(uuid4()), "text": "x"}
    assert title("incident.note_edit", **note) == "Edit your note"
    assert title("incident.ticket", incident_id=INCIDENT, unlink=True) == "Unlink the ticket"
    assert title("incident.ticket", incident_id=INCIDENT, number="INC0041235") == "Link a ticket"
    # An unreadable incident falls back to a plain title; the preview gives the reason.
    assert title("incident.link_alerts", incident_id=INCIDENT, alert_ids=[ALERT]) == "Link alerts"
    assert ops.alerts_title("Link", 1) == "Link 1 alert"
    assert ops.alerts_title("Move", 2) == "Move 2 alerts"


# Inverses (Undo) ---------------------------------------------------------------------


def item(kind, payload=None, before=None, target=INCIDENT):
    return {
        "kind": kind,
        "target": {"type": "incident", "id": target, "title": "Checkout slow"},
        "payload": payload or {},
        "before": before or {},
        "result": {"outcome": "applied"},
    }


def test_inverses_restore_the_previous_values():
    """Requirements: REV-79; assistant 7."""
    assert operations.inverse_of(item("incident.assign", before={"assignee_id": None})) == {
        "kind": "incident.assign",
        "args": {"incident_id": INCIDENT, "assignee_id": None},
    }
    assert (
        operations.inverse_of(item("incident.assign", before={"assignee_id": OTHER}))["args"][
            "assignee_id"
        ]
        == OTHER
    )
    for kind, previous, back in (
        ("incident.resolve", "investigating", "incident.investigate"),
        ("incident.resolve", "open", "incident.reopen"),
        ("incident.reopen", "resolved", "incident.resolve"),
        ("incident.investigate", "open", "incident.reopen"),
    ):
        assert operations.inverse_of(item(kind, before={"status": previous})) == {
            "kind": back,
            "args": {"incident_id": INCIDENT},
        }
    old = {"title": "Old", "description": "Before"}
    assert operations.inverse_of(item("incident.edit", before=old)) == {
        "kind": "incident.edit",
        "args": {"incident_id": INCIDENT, "title": "Old", "description": "Before"},
    }
    assert operations.inverse_of(item("incident.link_alerts", {"alert_ids": [ALERT]})) == {
        "kind": "incident.unlink_alerts",
        "args": {"incident_id": INCIDENT, "alert_ids": [ALERT]},
    }
    assert (
        operations.inverse_of(item("incident.unlink_alerts", {"alert_ids": [ALERT]}))["kind"]
        == "incident.link_alerts"
    )
    moved = {
        "source_id": OTHER,
        "destination_id": INCIDENT,
        "destination_revision": "4",
        "alert_ids": [ALERT, SECOND],
    }
    assert operations.inverse_of(item("incident.move_alerts", moved)) == {
        "kind": "incident.move_alerts",
        "args": {"source_id": INCIDENT, "destination_id": OTHER, "alert_ids": [ALERT, SECOND]},
    }
    note = item("incident.note_edit", {"note_id": ALERT, "text": "New"}, {"text": "Old"})
    assert operations.inverse_of(note)["args"] == {
        "incident_id": INCIDENT,
        "note_id": ALERT,
        "text": "Old",
    }


def test_undo_compares_what_a_change_left_with_what_is_there_now():
    """Requirements: REV-79; assistant 7 (a later change is not replaced)."""
    for kind, left, later in (
        ("incident.assign", {"assignee_id": OTHER}, {"assignee_id": None}),
        ("incident.resolve", {"status": "resolved"}, {"status": "investigating"}),
        ("incident.edit", {"title": "New", "description": ""}, {"title": "Newer"}),
        ("incident.note_edit", {"note_id": ALERT, "text": "New"}, {"text": "Newer"}),
    ):
        applied = item(kind, left)
        assert not operations.changed_since(applied, {"before": dict(left)}), kind
        assert operations.changed_since(applied, {"before": {**left, **later}}), kind
    for kind in ("alert.assign", "alert.unassign"):
        owner = OTHER if kind == "alert.assign" else None
        applied = item(kind, {"kind": "set_assignee", "value": owner})
        assert not operations.changed_since(applied, {"before": {"assignee_id": owner}})
        assert operations.changed_since(applied, {"before": {"assignee_id": SECOND}})


def test_creates_notes_added_and_tickets_have_no_undo():
    """Requirements: REV-79; assistant 7."""
    for kind in ("incident.create", "incident.note_add", "incident.ticket"):
        assert operations.inverse_of(item(kind)) is None
    unapplied = {**item("incident.resolve", before={"status": "open"}), "result": None}
    assert operations.inverse_of(unapplied) is None


# What the model hears of a card --------------------------------------------------------


def test_the_model_hears_what_an_incident_card_holds():
    """Requirements: REV-79; assistant 6. One incident is one item however many alerts it
    gains or loses, and a new one's card is headed only "New incident"; a change to
    several incidents counts them."""
    new = create_item()
    new["payload"]["alert_ids"] = [ALERT, SECOND]
    assert op("incident.create").contents([new]) == ("1 incident “Checkout slow” with 2 alerts")
    for kind in ("incident.link_alerts", "incident.unlink_alerts", "incident.move_alerts"):
        held = item(kind, {"alert_ids": [ALERT, SECOND]})
        assert op(kind).contents([held]) == "2 alerts"
    assert op("incident.resolve").contents([item("incident.resolve")] * 2) == "2 incidents"


# Create: severity chosen on the card ---------------------------------------------------


def create_item(severity=None):
    plan = ops.Membership()
    return {
        "index": 0,
        "kind": "incident.create",
        "target": {"type": "incident", "title": "Checkout slow"},
        "fields": ops.create_rows("Checkout slow", severity, "Card errors", plan),
        "payload": {
            "title": "Checkout slow",
            "description": "Card errors",
            "severity": severity,
            "alert_ids": [],
        },
        "editable": None if severity else "severity",
        "command_id": str(uuid4()),
    }


def test_unstated_severity_has_no_row_and_the_card_choice_fills_it():
    """Requirements: REV-79; assistant 6; incident operations 1."""
    pending = create_item()
    assert [row["label"] for row in pending["fields"]] == ["Title", "Status", "Description"]
    assert {"label": "Status", "kind": "incident_status", "new": "open"} in pending["fields"]
    operations.apply_edits({"items": [pending]}, [edit(severity="critical")])
    assert pending["payload"]["severity"] == "critical"
    assert pending["fields"][1] == {"label": "Severity", "kind": "severity", "new": "critical"}
    for wrong in (edit(severity="urgent"), edit(text="x"), edit()):
        with pytest.raises(AppError) as error:
            op("incident.create").edit(create_item(), wrong)
        assert error.value.code == "invalid_edit"
    stated = create_item("high")
    assert stated["fields"][1] == {"label": "Severity", "kind": "severity", "new": "high"}
    with pytest.raises(AppError):  # a stated severity is not editable
        operations.apply_edits({"items": [stated]}, [edit(severity="low")])


def test_create_without_a_severity_is_refused_at_approval():
    """Requirements: REV-79; assistant 6; incident operations 1."""
    with pytest.raises(AppError) as error:
        op("incident.create").execute(None, ctx(), create_item())
    assert error.value.code == "severity_required" and error.value.status == 422
    assert reason_for(error.value) == "Choose a severity on the card before approving."


# Rows that need no stored state ------------------------------------------------------


def test_edit_rows_diff_changed_fields_and_name_the_rest():
    """Requirements: REV-79; assistant 5; incident operations 2."""
    before = {"title": "EU settlement failing", "description": "Batch failed."}
    rows, unchanged = ops.content_rows(
        before, {"title": "EU acquirer settlement failing", "description": "Batch failed."}
    )
    assert unchanged == ["Description"]
    assert rows[0]["label"] == "Title" and rows[0]["kind"] == "text_diff"
    assert [part["op"] for part in rows[0]["diff"]] == ["same", "ins", "same"]
    assert "".join(part["text"] for part in rows[0]["diff"]) == "EU acquirer settlement failing"
    assert ops.content_rows(before, dict(before)) == ([], ["Title", "Description"])


def alert(title):
    return {"id": uuid4(), "message": title, "labels": {}, "severity": "critical"}


def test_alert_rows_name_left_out_alerts_and_suggest_move():
    """Requirements: REV-79; assistant 3 and 5; incident operations 5 and 6."""
    row = ops.alerts_row([alert("CPU high"), alert("CPU high"), alert("Disk full")], "added")
    assert row == {
        "label": "Alerts",
        "kind": "chips",
        "new": {"added": ["CPU high", "CPU high (2)", "Disk full"], "removed": [], "kept": []},
    }
    one = ops.elsewhere_text([(alert("Card auth latency"), {"title": "Card auth slow"})])
    assert one == "Left out: “Card auth latency” is already in “Card auth slow”. Ask me to move it."
    two = ops.elsewhere_text([(alert("A"), {"title": "X"}), (alert("B"), {"title": "Y"})])
    assert two.endswith("Ask me to move them.") and "“B” is already in “Y”" in two
    plan = ops.Membership(change=[alert("Settlement failed")], missing=2)
    rows = ops.create_rows("Settlement", "critical", "", plan)
    assert [r["kind"] for r in rows] == ["text", "severity", "incident_status", "chips", "warning"]
    assert rows[-1]["text"] == "2 alerts you named are not available and were left out."


def test_ticket_links_match_the_incident_page():
    """Requirements: REV-79; assistant 3; incident operations 15 (REV-70)."""
    base = "https://acme.service-now.com"
    link = ops.ticket_number_url(base, "INC0041235")
    assert link == base + "/nav_to.do?uri=task.do%3Fsysparm_query%3Dnumber%3DINC0041235"
    assert ops.number_from_link(link) == "INC0041235"
    assert ops.number_from_link(base + "/incident.do?sys_id=9d38") is None
    assert ops.number_from_link(base + "/x?a=1&number=inc0048213") == "INC0048213"
    assert ops.short_link("https://acme.service-now.com/x") == "acme.service-now.com/x"
    long = ops.short_link(base + "/nav_to.do?uri=incident.do?sys_id=" + "7f3a" * 20)
    assert long.startswith("acme.service-now.com/…") and long.endswith("7f3a7f3a")
    none = {"url": None, "number": None}
    rows = ops.ticket_rows(none, {"url": link, "number": "INC0041235"})
    assert rows[0] == {"label": "Ticket", "kind": "text", "old": "None", "new": "INC0041235"}
    assert [r["kind"] for r in rows] == ["text", "text", "test"]
    unlinked = ops.ticket_rows({"url": link, "number": None}, none)
    assert unlinked == [
        {"label": "Ticket", "kind": "text", "old": "ServiceNow ticket", "new": "None"}
    ]


def test_conflict_reason_names_who_and_when():
    """Requirements: REV-79; assistant 6."""
    omer = str(uuid4())
    latest = {"actor_id": omer, "name": "Omer Katz"}
    assert (
        ops.conflict_reason(latest, omer, 20) == "Omer Katz took it 20 seconds before you approved."
    )
    assert (
        ops.conflict_reason(latest, None, 120)
        == "Omer Katz changed it 2 minutes before you approved."
    )
    system = {"actor_id": None, "name": None}
    assert (
        ops.conflict_reason(system, None, 5)
        == "The incident changed 5 seconds before you approved."
    )
    assert (
        ops.conflict_reason(latest, omer, 20, "pressed Undo")
        == "Omer Katz took it 20 seconds before you pressed Undo."
    )
