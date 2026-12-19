"""Requirements: REV-80; assistant 2, 3, 4 and 5.

The selected alerts without a database: the request fields, the receipt fingerprint,
what the model is told, how ``"selected"`` becomes IDs and how the selection is read in
pages. Rows, notes and history are in memory.
"""

from __future__ import annotations

import asyncio
from contextlib import nullcontext
from datetime import timedelta
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from keep.assistant import operations, routes, runtime, selection, tools, turn, views
from keep.assistant.prompt import system_prompt

from assistant_fake_model import FakeModel, text, tools as calls
from test_assistant_core import (  # noqa: F401 -- fixtures
    ALERTS,
    BASE,
    ME,
    NOW,
    FakeRequest,
    app_client,
    client_for,
    memory,
    new_turn,
    run_stream,
    scripted,
)

SELECTED = [str(uuid4()) for _ in range(3)]


# The request -----------------------------------------------------------------------


def message_body(**context):
    return routes.MessageBody(
        command_id=str(uuid4()), text="Assign them to me", context={"section": "alerts", **context}
    )


@pytest.mark.parametrize(
    "ids",
    [[str(uuid4()) for _ in range(101)], ["nope"], [str(uuid4()).upper()], "selected", [None]],
    ids=["101", "not-a-uuid", "upper-case", "not-a-list", "null"],
)
def test_unusable_selection_is_refused_before_anything_is_stored(monkeypatch, ids):
    """Requirements: REV-80; assistant 5 (A3)."""
    reached = []
    monkeypatch.setattr(turn, "lookup", lambda *a: reached.append("message"))
    monkeypatch.setattr(routes.approval, "approve", lambda *a: reached.append("approve"))
    with app_client(runtime.Assistant(SimpleNamespace(provider="openai"))) as client:
        sent = client.post(
            f"{BASE}/chats/{uuid4()}/messages",
            json={
                "command_id": str(uuid4()),
                "text": "hi",
                "context": {"section": "alerts", "selected_alert_ids": ids},
            },
        )
        approved = client.post(
            f"{BASE}/proposals/{uuid4()}/approve",
            json={"command_id": str(uuid4()), "selected_alert_ids": ids},
        )
    assert (sent.status_code, approved.status_code) == (422, 422)
    assert reached == []


def test_repeated_ids_count_once_and_keep_their_order():
    """Requirements: REV-80; assistant 5 (A3)."""
    ids = [SELECTED[1], SELECTED[0], SELECTED[1]]
    assert message_body(selected_alert_ids=ids).context.selected_alert_ids == ids[:2]
    body = routes.ApproveBody(command_id=str(uuid4()), selected_alert_ids=ids)
    assert body.selected_alert_ids == ids[:2]
    hundred = [str(uuid4()) for _ in range(100)]
    assert message_body(selected_alert_ids=hundred).context.selected_alert_ids == hundred


@pytest.mark.parametrize("context", [{}, {"selected_alert_ids": []}, {"selected_alert_ids": None}])
def test_fingerprint_without_a_selection_is_the_one_from_before(context):
    """Requirements: REV-80; assistant 5 (A11): a retry that crosses the deployment
    still replays."""
    body = message_body(**context)
    assert turn.fingerprint("chat", body) == {
        "target": "chat",
        "command_id": body.command_id,
        "text": "Assign them to me",
        "context": {
            "section": "alerts",
            "alert_id": None,
            "incident_id": None,
            "preset_id": None,
            "dashboard_id": None,
            "rule_id": None,
            "window_id": None,
            "feed": None,
        },
    }


def test_fingerprint_covers_the_selection():
    """Requirements: REV-80; assistant 5: another selection is another message."""
    payload = turn.fingerprint("chat", message_body(selected_alert_ids=SELECTED))
    assert payload["context"]["selected_alert_ids"] == SELECTED


# What the model is told ---------------------------------------------------------------


def prompt_for(screen, role="edit"):
    return system_prompt(
        actor={"display_name": "Dana", "id": ME},
        role=role,
        tenant={"name": "Payments", "kind": "specific"},
        screen=screen,
    )


def test_prompt_holds_the_number_of_selected_alerts_and_never_their_ids():
    """Requirements: REV-80; assistant 2 and 4."""
    screen = {"section": "alerts", "selected_alert_ids": SELECTED}
    prompt = prompt_for(screen)
    assert '"selected_alerts":3' in prompt
    assert not [alert for alert in SELECTED if alert in prompt]
    assert 'alert_ids ["selected"]' in prompt and "read_selected_alerts" in prompt
    assert screen["selected_alert_ids"] == SELECTED  # the turn's own copy is untouched
    viewer = prompt_for(screen, role="view")
    assert "read_selected_alerts" in viewer and '["selected"]' not in viewer


def test_prompt_without_a_selection_says_to_ask():
    """Requirements: REV-80; assistant 2 (nothing selected means ask)."""
    prompt = prompt_for({"section": "alerts"})
    assert "No alerts are selected" in prompt and "ask which alerts" in prompt
    assert "selected_alerts" not in prompt.replace("read_selected_alerts", "")


# "selected" in a change -------------------------------------------------------------


def run_selected(script, selected):
    request = FakeRequest()

    async def go():
        with FakeModel(script) as fake:
            started = new_turn(request)
            if selected:
                started.screen["selected_alert_ids"] = list(selected)
            events, _ = await run_stream(request, started, client_for("openai", fake))
            answers = [m for m in fake.requests[-1][2]["messages"] if m["role"] == "tool"]
            return events, [json.loads(m["content"]) for m in answers]

    return asyncio.run(go())


def test_selected_becomes_the_messages_alerts_before_validation(memory, scripted):  # noqa: F811
    """Requirements: REV-80; assistant 4 (A1)."""
    events, _ = run_selected(
        [
            calls(("propose_alert_assign", {"alert_ids": ["selected"], "assignee_id": ME})),
            text("Here is the change."),
        ],
        ALERTS[:3],
    )
    assert scripted == [("propose_alert_assign", tuple(ALERTS[:3]))]
    assert len(memory.proposals) == 1


def test_selected_without_a_selection_is_an_error_and_makes_no_card(memory, scripted):  # noqa: F811
    """Requirements: REV-80; assistant 4 (A3)."""
    events, answers = run_selected(
        [
            calls(("propose_alert_assign", {"alert_ids": ["selected"], "assignee_id": ME})),
            text("Which alerts?"),
        ],
        [],
    )
    assert "No alerts are selected" in answers[0]["error"]
    assert scripted == [] and memory.proposals == []
    assert "step" not in [name for name, _ in events]


def test_read_and_display_tools_do_not_take_selected(memory, scripted):  # noqa: F811
    """Requirements: REV-80; assistant 4: only change tools take it."""
    _, answers = run_selected(
        [calls(("show_alerts", {"alert_ids": ["selected"]})), text("Sorry.")], ALERTS[:3]
    )
    assert answers[0]["error"] == "Invalid arguments: alert_ids"


OTHER = {
    "assignee_id": ME,
    "duration_minutes": 60,
    "text": "Looking into it",
    "title": "Payments down",
    "incident_id": str(uuid4()),
    "source_id": str(uuid4()),
    "destination_id": str(uuid4()),
}
WITH_ALERTS = sorted(
    name for name, op in operations.proposable().items() if "alert_ids" in op.Args.model_fields
)


def test_every_change_with_alert_ids_is_covered():
    """Requirements: REV-80; assistant 3 (A1): seven alert and four incident changes."""
    assert WITH_ALERTS == [
        "propose_alert_assign",
        "propose_alert_dismiss",
        "propose_alert_end_dismissal",
        "propose_alert_note_add",
        "propose_alert_reopen",
        "propose_alert_resolve",
        "propose_alert_unassign",
        "propose_incident_create",
        "propose_incident_link_alerts",
        "propose_incident_move_alerts",
        "propose_incident_unlink_alerts",
    ]


@pytest.mark.parametrize("name", WITH_ALERTS)
def test_stored_arguments_hold_real_ids(name):
    """Requirements: REV-80; assistant 4 and 6: Prepare again repeats the same alerts."""
    operation = operations.proposable()[name]
    fields = operation.Args.model_fields
    sent = {key: value for key, value in OTHER.items() if key in fields}
    filled = selection.fill({**sent, "alert_ids": ["selected"]}, SELECTED)
    args = operations.validated(operation, filled)
    assert args.model_dump(mode="json")["alert_ids"] == SELECTED
    assert "selected" in fields["alert_ids"].description


def test_fill_keeps_other_ids_once_and_leaves_other_calls_alone():
    """Requirements: REV-80; assistant 4."""
    more = str(uuid4())
    filled = selection.fill({"alert_ids": [more, "selected", SELECTED[0]]}, SELECTED)
    assert filled == {"alert_ids": [more, *SELECTED]}
    for untouched in ({"alert_ids": [more]}, {"alert_ids": "selected"}, {"text": "selected"}):
        assert selection.fill(untouched, SELECTED) == untouched
    odd = {"alert_ids": ["selected", {"id": 1}]}  # refused by validation, not a crash
    assert selection.fill(odd, SELECTED)["alert_ids"][-1] == {"id": 1}


# Reading the selection ---------------------------------------------------------------

HEBREW = "התראה על עומס חריג במסד הנתונים של מערכת התשלומים "


def long_text(length):
    return (HEBREW * (length // len(HEBREW) + 1))[:length]


def stored_alert(alert_id):
    """An alert whose every text is as long as Keep stores it, in Hebrew."""
    wide = long_text(256)
    return {
        "id": alert_id,
        "schema_version": "v2",
        "key_field": wide,
        "name": wide,
        "message": long_text(8192),
        "severity": "critical",
        "status": "firing",
        "assignee_id": ME,
        "operator": str(uuid4()),
        "application": wide,
        "component": wide,
        "node_name": wide,
        "site": wide,
        "timestamp": NOW,
    }


@pytest.fixture
def stored(monkeypatch):
    """100 selected alerts, each with more notes and history than the tool reads."""
    ids = [str(uuid4()) for _ in range(100)]
    rows = {alert_id: stored_alert(alert_id) for alert_id in ids}
    name = long_text(256)

    def enrich(conn, tenant, found):
        return [
            {
                **row,
                "display_status": "acknowledged",
                "assignee_display_name": name,
                "operator_display_name": name,
            }
            for row in found
        ]

    def collection(turn_, alert_id, kind, limit):
        assert limit == 3
        at = [(NOW - timedelta(hours=n)).isoformat() for n in range(limit)]
        if kind == "notes":
            return [
                {
                    "id": str(uuid4()),
                    "text": long_text(10000),
                    "actor_id": ME,
                    "actor_display_name": name,
                    "created_at": when,
                }
                for when in at
            ]
        return [
            {
                "kind": "incident_alerts_resolved",
                "recorded_at": when,
                "actor_display_name": name,
                "evidence": {"context": {"via": "assistant"}},
            }
            for when in at
        ]

    monkeypatch.setattr(
        selection, "rows", lambda conn, tenant, wanted: [rows[i] for i in wanted if i in rows]
    )
    monkeypatch.setattr("keep.access.authorize", lambda *a, **k: ({"id": ME}, None, "edit"))
    monkeypatch.setattr("keep.alerts.state.with_current_assignee", lambda conn, row: row)
    monkeypatch.setattr("keep.shared.display_names.enrich_alerts", enrich)
    monkeypatch.setattr(tools, "_alert_collection", collection)
    return SimpleNamespace(ids=ids, rows=rows)


def read_all(selected, **arguments):
    """Every page as the model would read it: [(text, data)] and the refs."""
    tool = tools.TOOLS["read_selected_alerts"]
    started = new_turn(FakeRequest())
    started.screen["selected_alert_ids"] = list(selected)
    pages, refs, offset = [], [], 0
    while offset is not None:
        args = tool.Args.model_validate({"offset": offset, **arguments})
        outcome = tool.run(started, args)
        result = tools.result_text(tool.name, outcome.data)
        assert len(result.encode()) <= tools.MAX_RESULT_BYTES
        data = json.loads(result)["data"]
        assert data is not None  # never "too large"
        pages.append((result, data))
        refs += outcome.refs
        offset = data.get("next_offset")
        assert len(pages) < 20
    return pages, refs


def test_hundred_long_hebrew_alerts_are_read_in_at_most_five_calls(stored):
    """Requirements: REV-80; assistant 3 (A4)."""
    pages, refs = read_all(stored.ids)
    assert len(pages) <= 5
    rows = [row for _, data in pages for row in data["alerts"]]
    assert [row["id"] for row in rows] == stored.ids
    assert refs == [("alert", alert_id) for alert_id in stored.ids]
    assert {data["selected"] for _, data in pages} == {100}
    assert all("names_note" not in data for _, data in pages)
    row = rows[0]
    assert set(row) == {
        "id",
        "name",
        "severity",
        "display_status",
        "owner",
        "operator",
        "application",
        "component",
        "node_name",
        "site",
        # A stored v2 row without one is production (REV-85).
        "environment",
        "timestamp",
    }
    assert row["environment"] == "production"
    assert len(row["name"]) == 80 and {len(row[key]) for key in ("owner", "site")} == {40}
    assert "\\u05" not in pages[0][0]  # Hebrew as written


def test_selected_alerts_on_demo_nodes_come_with_a_note_and_stay_bounded(stored):
    """Requirements: REV-79, REV-80; assistant 3 (Q7). Keep records no test or demo
    status, so names that suggest one come with a note saying so, inside the same bound."""
    for row in stored.rows.values():
        row["node_name"] = "demo-" + long_text(250)
    pages, _ = read_all(stored.ids)
    assert len(pages) <= 5
    for _, data in pages:
        # Since REV-85 the note points to the environment field (user decision Q2).
        assert "only in its environment field" in data["names_note"]
        assert "demo-" in data["names_note"]


def test_notes_and_history_cover_the_first_thirty_in_at_most_four_calls(stored):
    """Requirements: REV-80; assistant 3 (A4)."""
    pages, _ = read_all(stored.ids, activity=True)
    assert len(pages) <= 4
    rows = [row for _, data in pages for row in data["alerts"]]
    assert [row["id"] for row in rows] == stored.ids[:30]
    for row in rows:
        assert len(row["notes"]) == 3 and len(row["history"]) == 3
        assert {len(note["text"]) for note in row["notes"]} == {200}
        assert row["history"][0]["via"] == "assistant"
    for _, data in pages:
        assert data["left_out"] == 70 and "70" in data["note"]
    few, _ = read_all(stored.ids[:30], activity=True)
    assert all("left_out" not in data for _, data in few)


def test_v1_alerts_show_their_object_and_short_values_are_left_out(stored):
    """Requirements: REV-80, REV-77; assistant 3."""
    first, second = stored.ids[:2]
    stored.rows[first].update(
        schema_version="v1", name=None, message="Disk full", component=None, object="db-1", site=""
    )
    del stored.rows[second]  # retired after the message was sent
    pages, refs = read_all(stored.ids[:3])
    rows = pages[0][1]["alerts"]
    assert [row["id"] for row in rows] == [first, stored.ids[2]]
    assert rows[0]["name"] == "Disk full" and rows[0]["object"] == "db-1"
    assert "component" not in rows[0] and "site" not in rows[0]
    assert rows[0]["timestamp"] == "2026-12-07T12:00:00Z"
    assert refs == [("alert", first), ("alert", stored.ids[2])]


def test_reading_without_a_selection_or_past_its_end_is_refused(stored):
    """Requirements: REV-80; assistant 3 and 10."""
    tool = tools.TOOLS["read_selected_alerts"]
    started = new_turn(FakeRequest())
    with pytest.raises(tools.ToolRefused, match="No alerts are selected"):
        tool.run(started, tool.Args())
    started.screen["selected_alert_ids"] = stored.ids[:3]
    with pytest.raises(tools.ToolRefused, match="3 alerts are selected"):
        tool.run(started, tool.Args(offset=3))


def test_viewers_can_read_a_selection():
    """Requirements: REV-80; assistant 1: questions need only view access."""
    assert "read_selected_alerts" in tools.available(FakeRequest(), "view")


def test_the_step_says_when_notes_and_history_are_read(memory, stored, monkeypatch):  # noqa: F811
    """Requirements: REV-80; assistant 5 (steps)."""
    table = {"read_selected_alerts": tools.TOOLS["read_selected_alerts"]}
    monkeypatch.setattr(turn, "available", lambda request, role: dict(table))
    events, _ = run_selected(
        [
            calls(("read_selected_alerts", {})),
            calls(("read_selected_alerts", {"activity": True})),
            text("Nobody has."),
        ],
        stored.ids[:3],
    )
    done = [data for name, data in events if name == "step" and data["state"] == "done"]
    assert [(step["label"], step.get("detail")) for step in done] == [
        ("Reading the selected alerts", None),
        ("Reading the selected alerts", "with their notes and history"),
    ]


# Tool results as written ----------------------------------------------------------------


def test_tool_results_keep_text_as_written_and_stay_bounded():
    """Requirements: REV-80; assistant 4: non-ASCII text isn't escaped, for every tool."""
    assert "עומס" in tools.result_text("get_alert", {"name": "עומס"})
    big = tools.result_text("get_alert", {"name": "ע" * (tools.MAX_RESULT_BYTES // 2)})
    assert json.loads(big)["data"] is None and "too large" in json.loads(big)["note"]
    # A lone surrogate can come back from the model's own arguments; it can't be sent on.
    assert tools.result_text("validate_cel", {"cel": "\ud800x"}).encode()


# Views and the approve answer ------------------------------------------------------------


def test_a_user_message_shows_how_many_alerts_it_was_sent_with():
    """Requirements: REV-80; assistant 5 (A8)."""

    def view(**screen):
        body = {"text": "Assign them to me", "context_label": "Alerts feed", "screen": screen}
        return views.message({"id": uuid4(), "role": "user", "created_at": NOW, "body": body})

    assert view(section="alerts", selected_alert_ids=SELECTED)["selected_alerts"] == 3
    assert "selected_alerts" not in view(section="alerts")
    assert "selected_alerts" not in view(section="alerts", selected_alert_ids=[])
    # Messages stored before screens were kept have none.
    old = {"id": uuid4(), "role": "user", "created_at": NOW, "body": {"text": "hi"}}
    assert "selected_alerts" not in views.message(old)


class Found:
    """A connection that answers the selection query from a dict."""

    def __init__(self, alerts):
        self.alerts, self.asked = alerts, []

    def execute(self, query, args):
        self.asked.append((" ".join(query.split()), args))
        wanted = args[1]
        found = [{"id": i, "revision": r} for i, r in self.alerts.items() if i in wanted]
        return SimpleNamespace(fetchall=lambda: list(reversed(found)))


def test_revisions_are_read_for_one_tenant_in_the_order_sent():
    """Requirements: REV-80; assistant 5: unreadable and retired alerts are dropped."""
    conn = Found({SELECTED[0]: 7, SELECTED[2]: 12})
    assert list(selection.revisions(conn, "tenant", SELECTED).items()) == [
        (SELECTED[0], "7"),
        (SELECTED[2], "12"),
    ]
    ((query, args),) = conn.asked
    assert "a.tenant_id=%s" in query and "i.retired_at IS NULL" in query
    assert args == ("tenant", SELECTED)
    assert selection.revisions(conn, "tenant", []) == {} and len(conn.asked) == 1


def test_a_replayed_approval_carries_current_revisions_outside_the_receipt(monkeypatch):
    """Requirements: REV-80; assistant 5 (A10): the card's own alerts are included, so a
    row ticked while the change ran, or before the list rereads, is current too."""
    items = [{"target": {"type": "alert", "id": SELECTED[1]}}, {"target": {"type": "incident"}}]
    receipt = {"data": {"id": "p", "state": "applied", "items": items}, "meta": {}}
    payloads = []

    def command_result(conn, key, command_id, payload):
        payloads.append(payload)
        return receipt, b""

    conn = Found({SELECTED[0]: 9, SELECTED[1]: 4})
    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(db=SimpleNamespace(transaction=lambda: nullcontext(conn)))
        )
    )
    monkeypatch.setattr(routes.approval, "authorize", lambda *a, **k: ({"id": ME}, None, "edit"))
    monkeypatch.setattr(routes.approval, "command_result", command_result)
    command = str(uuid4())
    plain = routes.ApproveBody(command_id=command)
    chosen = routes.ApproveBody(command_id=command, selected_alert_ids=SELECTED)
    answer = routes.approval.approve(request, "tenant", "p", plain)
    assert answer == {"data": receipt["data"], "meta": {"alert_revisions": {SELECTED[1]: "4"}}}
    answer = routes.approval.approve(request, "tenant", "p", chosen)
    assert answer["data"] == receipt["data"]
    assert answer["meta"] == {"alert_revisions": {SELECTED[0]: "9", SELECTED[1]: "4"}}
    assert receipt["meta"] == {}
    assert payloads == [{"target": "p", "edits": []}] * 2
    items.pop(0)
    assert routes.approval.approve(request, "tenant", "p", plain) == receipt


def test_read_screen_keeps_only_the_readable_selection():
    """Requirements: REV-80; assistant 2 (A2)."""
    from keep.assistant.prompt import read_screen

    hidden = str(uuid4())
    conn = Found({SELECTED[0]: 1, SELECTED[1]: 1})
    context = {"section": "alerts", "selected_alert_ids": [SELECTED[1], hidden, SELECTED[0]]}
    label, screen = read_screen(conn, "tenant", context)
    assert screen == {"section": "alerts", "selected_alert_ids": [SELECTED[1], SELECTED[0]]}
    assert label == "Alerts"
    _, none = read_screen(conn, "tenant", {"section": "alerts", "selected_alert_ids": [hidden]})
    assert none == {"section": "alerts"}
