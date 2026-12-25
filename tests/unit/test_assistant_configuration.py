"""Requirements: REV-79; assistant 3, 5 and 7.

The configuration change operations without a database: tool arguments, titles,
Undo inverses, dashboard placement, column chips, the rule reset warning and the
text the change card shows. Previews against real rows are delivery's
``tests/integration/test_assistant_configuration.py``.
"""

from __future__ import annotations

from contextlib import nullcontext
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from keep.assistant import operations, tools
from keep.assistant.operations import ProposalRefused, configuration as cfg
from keep.cel.compiler import PROFILE
from keep.shared.errors import AppError

KINDS = (
    "maintenance.create",
    "maintenance.edit",
    "maintenance.enable",
    "maintenance.disable",
    "preset.create",
    "preset.edit",
    "dashboard.create",
    "dashboard.add_panel",
    "dashboard.edit_panel",
    "rule.create",
    "rule.edit",
    "rule.enable",
    "rule.disable",
)
NEVER = (
    "delete",
    "remove",
    "operator",
    "api_key",
    "key",
    "grant",
    "permission",
    "tenant_setting",
    "integration",
    "html",
    "image",
    "servicenow",
    "grafana",
)


def op(kind):
    return operations.load()[kind]


def args(kind, **values):
    return operations.validated(op(kind), values)


def ids(count=1):
    return [str(uuid4()) for _ in range(count)]


def panel(x, y, w=3, h=2, kind="count", **extra):
    return {
        "id": str(uuid4()),
        "type": kind,
        "title": None,
        "x": x,
        "y": y,
        "w": w,
        "h": h,
        **extra,
    }


# Tools --------------------------------------------------------------------------


def test_every_configuration_kind_has_a_propose_tool_outside_the_never_list():
    """Requirements: REV-79; assistant 3 and 10 (A13)."""
    tools = {op(kind).tool: kind for kind in KINDS}
    assert set(tools) == {"propose_" + kind.replace(".", "_") for kind in KINDS}
    assert not [name for name in tools if any(word in name for word in NEVER)]
    for kind in KINDS:
        operation = op(kind)
        assert operation.description and "<" not in operation.description
        assert operation.Args.model_json_schema()["type"] == "object"
    assert {op(kind).icon for kind in KINDS} == {
        "maintenance",
        "power",
        "preset",
        "dashboard",
        "rule",
    }


# Arguments ----------------------------------------------------------------------


def test_unknown_or_malformed_arguments_go_back_to_the_model():
    """Requirements: REV-79; assistant 3 and 4."""
    with pytest.raises(ProposalRefused, match="window_ids"):
        args("maintenance.disable", window_ids=["not-a-uuid"])
    with pytest.raises(ProposalRefused, match="window_ids"):
        args("maintenance.disable", window_ids=[])
    with pytest.raises(ProposalRefused, match="surprise"):
        args("rule.enable", rule_ids=ids(), surprise=True)
    with pytest.raises(ProposalRefused, match="name"):
        args(
            "maintenance.create",
            name="two\nlines",
            cel="true",
            timezone="UTC",
            start_local="2030-01-01T00:00:00",
            end_local="2030-01-01T01:00:00",
        )
    with pytest.raises(ProposalRefused, match="thresholds.0.color"):
        args(
            "dashboard.add_panel",
            dashboard_id=ids()[0],
            preset_id=ids()[0],
            thresholds=[{"lower_bound": 5, "color": "pink"}],
        )
    with pytest.raises(ProposalRefused, match="severity"):
        args("rule.create", name="R", severity="urgent", conditions=[{"label": "A", "cel": "true"}])


def test_repeated_targets_are_one_item_each():
    """Requirements: REV-79; assistant 3 and 5."""
    one, two = ids(2)
    parsed = args("maintenance.enable", window_ids=[one, two, one])
    assert op("maintenance.enable").targets(parsed) == [{"window_id": one}, {"window_id": two}]
    parsed = args("rule.disable", rule_ids=[two, two])
    assert op("rule.disable").targets(parsed) == [{"rule_id": two}]


def test_maintenance_edit_is_one_kind_of_change_at_a_time():
    """Requirements: REV-79; assistant 3; maintenance 3 (tagged edits)."""
    edit = op("maintenance.edit")
    window = ids()[0]
    with pytest.raises(ProposalRefused, match="separate change"):
        edit.targets(args("maintenance.edit", window_id=window, name="New", cel="true"))
    with pytest.raises(ProposalRefused, match="separate change"):
        edit.targets(args("maintenance.edit", window_id=window, reason="x", timezone="UTC"))
    with pytest.raises(ProposalRefused, match="Say what to change"):
        edit.targets(args("maintenance.edit", window_id=window))
    assert cfg.window_edit_body({"name": "N", "reason": ""}) == {
        "kind": "metadata",
        "name": "N",
        "reason": "",
    }
    assert cfg.window_edit_body({"timezone": "Europe/London"}) == {
        "kind": "timezone",
        "timezone": "Europe/London",
    }
    assert cfg.window_edit_body(
        {"timezone": "UTC", "end_local": "2030-01-01T02:00:00", "cel": "true"}
    ) == {"kind": "schedule", "timezone": "UTC", "end_local": "2030-01-01T02:00:00", "cel": "true"}


def test_maintenance_edit_sends_only_what_changes():
    """Requirements: REV-79; assistant 3 and 5; maintenance 3."""
    body = {
        "kind": "schedule",
        "timezone": "UTC",
        "start_local": "2030-01-01T00:00:00",
        "end_local": "2030-01-01T02:00:00",
        "end_occurrence": None,
        "cel": "true",
    }
    assert cfg.minimal_edit(body, ["end_at"]) == {
        "kind": "schedule",
        "end_local": "2030-01-01T02:00:00",
    }
    assert cfg.minimal_edit(body, ["timezone"]) == {"kind": "timezone", "timezone": "UTC"}
    assert cfg.minimal_edit(body, ["cel", "timezone"]) == {
        "kind": "schedule",
        "timezone": "UTC",
        "cel": "true",
    }
    metadata = {"kind": "metadata", "name": "Same", "reason": "New"}
    assert cfg.minimal_edit(metadata, ["reason"]) == {"kind": "metadata", "reason": "New"}


def test_a_change_must_name_something_to_change():
    """Requirements: REV-79; assistant 3 and 4."""
    one = ids()[0]
    for kind, values in (
        ("preset.edit", {"preset_id": one}),
        ("rule.edit", {"rule_id": one}),
        ("dashboard.edit_panel", {"dashboard_id": one, "panel_id": ids()[0]}),
    ):
        with pytest.raises(ProposalRefused, match="Say what to change"):
            op(kind).targets(args(kind, **values))


def test_alert_tables_have_no_thresholds():
    """Requirements: REV-79; assistant 3 (dashboards); dashboards 3 (REV-63)."""
    preset = ids()[0]
    threshold = [{"lower_bound": 5, "color": "red"}]
    with pytest.raises(ProposalRefused, match="no thresholds"):
        op("dashboard.add_panel").targets(
            args(
                "dashboard.add_panel",
                dashboard_id=ids()[0],
                type="table",
                preset_id=preset,
                thresholds=threshold,
            )
        )
    with pytest.raises(ProposalRefused, match="no thresholds"):
        op("dashboard.create").targets(
            args(
                "dashboard.create",
                name="D",
                panels=[{"type": "table", "preset_id": preset, "thresholds": threshold}],
            )
        )
    with pytest.raises(ProposalRefused, match="type"):
        args("dashboard.add_panel", dashboard_id=ids()[0], type="html", preset_id=preset)


def test_definition_errors_read_without_the_validator_prefix():
    """Requirements: REV-79; assistant 5."""
    from keep.configuration.models import PresetDefinition

    with pytest.raises(AppError) as caught:
        cfg.checked(
            PresetDefinition,
            {"name": "P", "cel": "true", "sort": cfg.DEFAULT_SORT, "columns": ["nope"]},
        )
    assert caught.value.status == 422
    assert caught.value.message == "columns: Duplicate or unsupported columns"


# Titles -------------------------------------------------------------------------


def test_titles_follow_the_mock():
    """Requirements: REV-79; assistant 3 and 5 (approved mock, ConfigOps)."""
    assert op("maintenance.create").title(None, None, None, 1) == "New maintenance window"
    assert op("preset.create").title(None, None, None, 1) == "New preset"
    assert op("rule.create").title(None, None, None, 1) == "New rule"
    parsed = args("dashboard.create", name="  Payments ")
    assert op("dashboard.create").title(None, None, parsed, 1) == "New dashboard “Payments”"
    windows = args("maintenance.disable", window_ids=ids(3))
    assert (
        op("maintenance.disable").title(None, None, windows, 3) == "Turn off 3 maintenance windows"
    )
    rules = args("rule.enable", rule_ids=ids(2))
    assert op("rule.enable").title(None, None, rules, 2) == "Turn on 2 rules"


def test_unchanged_notes_name_what_was_left_out():
    """Requirements: REV-79; assistant 5 (footnote)."""
    assert (
        op("maintenance.disable").unchanged_note(1) == "1 window already turned off was left out."
    )
    assert op("rule.enable").unchanged_note(2) == "2 rules already turned on were left out."


# What the model hears of a card -------------------------------------------------


def test_the_model_hears_what_a_new_dashboard_card_holds(monkeypatch):
    """Requirements: REV-79; assistant 6. The card is one item however many panels it
    lists; told only that, the model warned that four of five panels were missing."""
    presets = {preset: f"Preset {n}" for n, preset in enumerate(ids(5), 1)}

    class Presets:
        def execute(self, query, values):
            rows = [{"id": i, "name": presets[i]} for i in values[1]] if "presets" in query else []
            return SimpleNamespace(fetchall=lambda: rows, fetchone=lambda: None)

    monkeypatch.setattr(cfg, "unique_name", lambda *_: None)
    monkeypatch.setattr("keep.access.authorize", lambda *_: ({"id": ids()[0]}, None, "edit"))
    db = SimpleNamespace(transaction=lambda: nullcontext(Presets()))
    turn = SimpleNamespace(
        request=SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(db=db))),
        tenant_id=ids()[0],
        tenant={"kind": "specific"},
    )
    parsed = args("dashboard.create", name="Payments", panels=[{"preset_id": i} for i in presets])
    outcome = tools.propose_tool(op("dashboard.create")).run(turn, parsed)
    (card,) = outcome.proposal["items"]
    assert len(card["payload"]["panels"]) == 5
    assert outcome.data["card"] == "1 dashboard “Payments” with 5 panels"
    assert not {"items", "title"} & set(outcome.data)


# Undo inverses ------------------------------------------------------------------


def item(kind, target_id, before=None):
    return {"kind": kind, "target": {"id": target_id}, "before": before or {}}


def test_turning_on_and_off_swap_as_inverses():
    """Requirements: REV-79; assistant 7."""
    one = ids()[0]
    assert op("maintenance.enable").inverse(item("maintenance.enable", one)) == {
        "kind": "maintenance.disable",
        "args": {"window_id": one},
    }
    assert op("maintenance.disable").inverse(item("maintenance.disable", one)) == {
        "kind": "maintenance.enable",
        "args": {"window_id": one},
    }
    assert op("rule.enable").inverse(item("rule.enable", one)) == {
        "kind": "rule.disable",
        "args": {"rule_id": one},
    }
    assert op("rule.disable").inverse(item("rule.disable", one))["kind"] == "rule.enable"


def test_edits_restore_the_previous_values_and_creates_have_no_undo():
    """Requirements: REV-79; assistant 7."""
    one = ids()[0]
    before = {"name": "Old", "reason": ""}
    assert op("maintenance.edit").inverse(item("maintenance.edit", one, before)) == {
        "kind": "maintenance.edit",
        "args": {"window_id": one, "name": "Old", "reason": ""},
    }
    preset = {
        "name": "P",
        "cel": "true",
        "sort": cfg.DEFAULT_SORT,
        "columns": ["severity"],
        "group_by": None,
        "noisy": False,
    }
    inverse = op("preset.edit").inverse(item("preset.edit", one, preset))
    assert inverse == {"kind": "preset.edit", "args": {"preset_id": one, **preset, "group_by": ""}}
    # The inverse arguments are themselves valid tool arguments.
    args("preset.edit", **inverse["args"])
    panel_before = {"panel_id": ids()[0], "title": "", "w": 3}
    assert op("dashboard.edit_panel").inverse(item("dashboard.edit_panel", one, panel_before)) == {
        "kind": "dashboard.edit_panel",
        "args": {"dashboard_id": one, **panel_before},
    }
    rule = {
        "name": "R",
        "description": "",
        "severity": "high",
        "conditions": [{"id": ids()[0], "label": "A", "cel": "true"}],
        "group_by": [],
        "window_minutes": 10,
    }
    inverse = op("rule.edit").inverse(item("rule.edit", one, rule))
    assert inverse == {"kind": "rule.edit", "args": {"rule_id": one, **rule}}
    args("rule.edit", **inverse["args"])
    for kind in (
        "maintenance.create",
        "preset.create",
        "dashboard.create",
        "dashboard.add_panel",
        "rule.create",
    ):
        assert op(kind).inverse(item(kind, one)) is None


def test_undo_compares_what_an_edit_left_with_what_is_there_now():
    """Requirements: REV-79; assistant 7 (a later change is not replaced)."""

    def changed(kind, payload, now, before=None):
        applied = {"kind": kind, "payload": payload, "before": before or {}}
        return operations.changed_since(applied, {"before": now})

    operations.load()
    # Presets and rules restore the whole definition, so any field counts.
    preset = {"name": "P", "cel": "true", "columns": ["severity"], "noisy": True}
    assert not changed("preset.edit", preset, dict(preset))
    assert changed("preset.edit", preset, {**preset, "columns": ["severity", "message"]})
    rule = {"name": "R", "window_minutes": 10, "conditions": [{"id": "1", "cel": "true"}]}
    assert not changed("rule.edit", rule, dict(rule))
    assert changed("rule.edit", rule, {**rule, "window_minutes": 20})
    # A window compares only what the edit set; seconds may be left out of its times.
    window = {"kind": "schedule", "end_local": "2026-12-10T18:00"}
    there = {"end_local": "2026-12-10T18:00:00", "timezone": "Europe/London"}
    assert not changed("maintenance.edit", window, there)
    assert changed("maintenance.edit", window, {**there, "end_local": "2026-12-10T19:00:00"})
    # A dashboard compares the edited panel; other panels may have changed.
    one = panel(0, 0, w=5, title=None, preset_id=ids()[0])
    one["thresholds"] = [{"lower_bound": "5", "color": "red"}]
    other = panel(6, 0, title="Other", preset_id=ids()[0])
    payload, before = {"name": "D", "panels": [other, one]}, {"panel_id": one["id"]}
    now = {"panel_id": one["id"], "title": "", "w": 5}
    now["thresholds"] = [{"lower_bound": 5, "color": "red"}]
    assert not changed("dashboard.edit_panel", payload, now, before)
    assert changed("dashboard.edit_panel", payload, {**now, "title": "Renamed"}, before)
    assert changed("dashboard.edit_panel", payload, {**now, "thresholds": []}, before)
    # Turning on and off has two states: the preview leaves out what is already back.
    assert not changed("rule.enable", {}, {})


# Dashboards ---------------------------------------------------------------------


def test_new_panels_take_the_first_free_spot_without_moving_others():
    """Requirements: REV-79; assistant 3 (dashboards); dashboards 4."""
    assert cfg.first_gap([], 3, 2) == (0, 0)
    row_of_three = [panel(0, 0), panel(3, 0), panel(6, 0)]
    assert cfg.first_gap(row_of_three, 3, 2) == (9, 0)
    assert cfg.first_gap(row_of_three, 6, 2) == (0, 2)
    # A gap left in the stored layout is used as it is.
    holed = [panel(0, 0, 12, 2), panel(0, 4, 12, 2)]
    assert cfg.first_gap(holed, 6, 2) == (0, 2)
    assert cfg.first_gap([panel(0, 0, 12, 100)], 3, 2) is None
    preset = ids()[0]
    count = cfg.new_panel(
        {
            "preset_id": preset,
            "thresholds": [
                {"lower_bound": 10, "color": "red"},
                {"lower_bound": 5, "color": "#ffaa00"},
            ],
        },
        [],
    )
    assert (count["type"], count["x"], count["y"], count["w"], count["h"]) == ("count", 0, 0, 3, 2)
    assert count["thresholds"] == [
        {"lower_bound": "5", "color": "#FFAA00"},
        {"lower_bound": "10", "color": "red"},
    ]
    table = cfg.new_panel({"type": "table", "preset_id": preset}, [count])
    assert (table["x"], table["y"], table["w"], table["h"], table["rows"]) == (3, 0, 6, 6, 10)
    assert "thresholds" not in table
    incidents = cfg.new_panel({"type": "incident_count", "preset_id": preset}, [])
    assert incidents["incident_status"] == "both"
    with pytest.raises(AppError) as caught:
        cfg.new_panel({"preset_id": preset}, [panel(0, 0, 12, 100)])
    assert caught.value.code == "no_room"


def test_resizing_pushes_collisions_down_then_compacts_like_the_editor():
    """Requirements: REV-79; assistant 3 (dashboards); dashboards 4 (placePanel)."""
    a, b, c = panel(0, 0), panel(3, 0), panel(0, 2)
    placed = {p["id"]: p for p in cfg.place([a, b, c], a["id"], {"w": 4})}
    assert (placed[a["id"]]["w"], placed[a["id"]]["y"]) == (4, 0)
    assert (placed[b["id"]]["x"], placed[b["id"]]["y"]) == (3, 2)
    assert placed[c["id"]]["y"] == 2
    # Shrinking lets the pushed panel rise again.
    back = {p["id"]: p for p in cfg.place(list(placed.values()), a["id"], {"w": 3})}
    assert back[b["id"]]["y"] == 0
    assert cfg.place([a], a["id"], {"x": 10, "w": 3}) is None
    assert cfg.place([a, panel(0, 2, 12, 98)], a["id"], {"h": 3}) is None
    assert [p["y"] for p in cfg.compact([panel(0, 5), panel(0, 9)])] == [0, 2]


def test_undo_of_a_resize_puts_back_the_places_it_changed(monkeypatch):
    """Requirements: REV-79; assistant 7 (edits restore the previous values);
    dashboards 4."""
    from keep.serialization import wire

    preset = ids()[0]
    left, side, edge = (panel(x, 0, preset_id=preset, thresholds=[]) for x in (0, 6, 9))
    board = {"id": ids()[0], "name": "Edge layout", "revision": 1, "panels": [left, side, edge]}
    original = [dict(p) for p in board["panels"]]
    monkeypatch.setattr(cfg, "_dashboard", lambda conn, ctx, dashboard_id: board)
    monkeypatch.setattr(cfg, "preset_names", lambda conn, ctx, panels, extra=(): {preset: "P"})
    edit = op("dashboard.edit_panel")
    draft = edit.preview(None, None, {"dashboard_id": board["id"], "panel_id": edge["id"], "w": 5})
    widened = {p["id"]: p for p in draft.payload["panels"]}
    # Growing at the right edge moves it left and pushes its neighbour down.
    assert (widened[edge["id"]]["x"], widened[edge["id"]]["w"]) == (7, 5)
    assert (widened[side["id"]]["x"], widened[side["id"]]["y"]) == (6, 2)
    board["panels"] = draft.payload["panels"]
    # As stored: the proposal document goes through wire().
    inverse = edit.inverse({"target": draft.target, "before": wire(draft.before)})
    back = edit.preview(None, None, inverse["args"])
    assert back.payload["panels"] == original


def test_layout_row_marks_new_changed_and_same_panels():
    """Requirements: REV-79; assistant 5 (layout row)."""
    preset = ids()[0]
    kept = panel(0, 0, preset_id=preset)
    html = panel(3, 0, kind="html", html="<p>x</p>")
    added = panel(6, 0, kind="incident_count", preset_id=preset, incident_status="open")
    layout = cfg.layout_row([added, html, kept], {preset: "Payments"}, {added["id"]: "new"})
    assert layout["kind"] == "layout" and layout["new"]["columns"] == 12
    assert [(p["title"], p["state"]) for p in layout["new"]["panels"]] == [
        ("Payments", "same"),
        ("HTML", "same"),
        ("Payments incidents", "new"),
    ]


def test_panel_rows_and_colours_read_as_the_mock():
    """Requirements: REV-79; assistant 5 (approved mock, ConfigOps 7)."""
    preset = ids()[0]
    names = {preset: "All firing"}
    incidents = {
        "type": "incident_count",
        "title": "Open incidents",
        "preset_id": preset,
        "incident_status": "both",
        "thresholds": [{"lower_bound": "3", "color": "red"}],
    }
    assert [(r["label"], r["new"]) for r in cfg.panel_rows(incidents, names)] == [
        ("Type", "Incident count"),
        ("Title", "Open incidents"),
        ("Counts", "Incidents of “All firing” alerts · Firing and investigating"),
        ("Colour", "Red from 3"),
    ]
    table = {"type": "table", "title": None, "preset_id": preset, "rows": 10}
    assert [r["label"] for r in cfg.panel_rows(table, names)] == ["Type", "Title", "Shows"]
    assert cfg.threshold_text([]) == "None"
    assert (
        cfg.threshold_text(
            [{"lower_bound": "10", "color": "dark-red"}, {"lower_bound": "5", "color": "#FFAA00"}]
        )
        == "#FFAA00 from 5, dark red from 10"
    )


# Presets ------------------------------------------------------------------------


def test_columns_show_as_chips_and_reordering_as_text():
    """Requirements: REV-79; assistant 3 (presets) and 5 (chips)."""
    old = ["severity", "message", "display_status", "node_name"]
    new = ["severity", "message", "display_status", "assignee_id"]
    assert cfg.column_chips(old, new) == {
        "added": ["Assignee"],
        "removed": ["Node"],
        "kept": ["Severity", "Alert", "Status"],
    }
    [chips] = cfg.columns_rows(old, new)
    assert chips["kind"] == "chips"
    [moved] = cfg.columns_rows(["severity", "message"], ["message", "severity"])
    assert (moved["kind"], moved["old"], moved["new"]) == (
        "text",
        "Severity, Alert",
        "Alert, Severity",
    )
    assert cfg.columns_rows(old, old) == []


def test_preset_rows_cover_only_what_changes():
    """Requirements: REV-79; assistant 3 (presets)."""
    old = {
        "name": "P",
        "cel": 'severity == "critical"',
        "sort": cfg.DEFAULT_SORT,
        "columns": cfg.DEFAULT_COLUMNS,
        "group_by": None,
        "noisy": False,
    }
    new = {
        **old,
        "cel": 'severity == "high"',
        "group_by": "site",
        "noisy": True,
        "sort": [
            {"field": "severity", "direction": "desc"},
            {"field": "timestamp", "direction": "asc"},
        ],
    }
    rows = {r["label"]: r for r in cfg.preset_rows(old, new)}
    assert list(rows) == ["Filter", "Sort", "Group by", "Sound"]
    assert rows["Filter"]["kind"] == "cel_diff"
    assert rows["Sort"]["old"] == "Last received, newest first"
    assert rows["Sort"]["new"] == "Severity, descending, then last received, oldest first"
    assert (rows["Group by"]["old"], rows["Group by"]["new"]) == ("No grouping", "Site")
    assert rows["Sound"]["new"] == "Noisy: alarm while it has alerts"


def test_matches_count_is_left_out_when_the_feed_cannot_count(monkeypatch):
    """Requirements: REV-79; assistant 3 (maintenance test row); search 4 (search_not_ready)."""
    from keep.configuration import count_routes
    from keep.shared.errors import unavailable

    def down(*_):
        raise unavailable("search_not_ready")

    monkeypatch.setattr(count_routes, "quick_counts", down)
    ctx = SimpleNamespace(tenant_id=ids()[0], request=None)
    assert cfg.current_matches(ctx, "true") is None
    monkeypatch.setattr(
        count_routes, "quick_counts", lambda *_: {"data": {"counts": {"matches": "7"}}}
    )
    assert cfg.current_matches(ctx, "true") == 7
    assert cfg.matches_text(5, 3, current=True) == "5 current alerts (was 3)"
    assert cfg.matches_text(1) == "1 alert"


# Maintenance times --------------------------------------------------------------


def test_window_times_show_in_the_windows_own_timezone():
    """Requirements: REV-79; assistant 5 (times); maintenance 2 (timezones)."""
    at = datetime(2026, 7, 1, 21, 0, tzinfo=UTC)
    assert cfg.when(at, "Europe/London") == "2026-07-01 22:00 BST"
    assert cfg.when(at, "UTC") == "2026-07-01 21:00 UTC"


def test_undo_times_name_the_occurrence_of_a_repeated_local_time():
    """Requirements: REV-79; assistant 7; maintenance 2 (ambiguous local times)."""
    first = datetime(2026, 10, 25, 0, 30, tzinfo=UTC)
    second = datetime(2026, 10, 25, 1, 30, tzinfo=UTC)
    assert cfg.local_endpoint(first, "Europe/London") == ("2026-10-25T01:30:00", "first")
    assert cfg.local_endpoint(second, "Europe/London") == ("2026-10-25T01:30:00", "second")
    assert cfg.local_endpoint(second, "UTC") == ("2026-10-25T01:30:00", None)
    previous = {
        "name": "W",
        "reason": "",
        "cel": "true",
        "timezone": "Europe/London",
        "start_at": second,
        "end_at": second,
    }
    assert cfg.window_before(previous, ["start_at"]) == {
        "start_local": "2026-10-25T01:30:00",
        "start_occurrence": "second",
        "timezone": "Europe/London",
    }
    assert cfg.window_before(previous, ["name"]) == {"name": "W"}


def test_window_rows_label_the_mock_fields():
    """Requirements: REV-79; assistant 3 (maintenance) and 5."""
    start = datetime(2030, 1, 1, 22, 0, tzinfo=UTC)
    previous = {
        "name": "W",
        "reason": "a",
        "cel": "true",
        "timezone": "UTC",
        "start_at": start,
        "end_at": start,
    }
    definition = {**previous, "cel": "false", "timezone": "Europe/London"}
    rows = cfg.window_rows(previous, definition, ["cel", "timezone"])
    assert [(r["label"], r["kind"]) for r in rows] == [
        ("Matches", "cel_diff"),
        ("Time zone", "text"),
    ]


# Correlation rules --------------------------------------------------------------


def stored_rule(**changes):
    first, second = ids(2)
    rule = {
        "id": ids()[0],
        "tenant_id": ids()[0],
        "created_at": datetime(2026, 1, 1, tzinfo=UTC),
        "revision": 3,
        "epoch": 2,
        "grouping_generation": 1,
        "epoch_boundary_at": datetime(2026, 1, 2, tzinfo=UTC),
        "epoch_boundary_order": 4,
        "name": "Settlement with DB lag",
        "description": "",
        "severity": "critical",
        "conditions": [
            {"id": first, "label": "Settlement failed", "cel": 'application == "settlement"'},
            {"id": second, "label": "DB lag", "cel": 'component == "db"'},
        ],
        "group_by": ["site"],
        "window_minutes": 15,
        "enabled": True,
        "deleted_at": None,
        "health": "healthy",
        "profile": PROFILE,
    }
    rule.update(changes)
    return rule


def definition_of(rule, **changes):
    keys = ("name", "description", "severity", "conditions", "group_by", "window_minutes")
    return {**{key: rule[key] for key in keys}, **changes}


def test_reset_warning_comes_from_the_rules_own_edit_classifier():
    """Requirements: REV-79; assistant 3 (rules); correlation 5; SC 9."""
    rule = stored_rule()
    first, second = rule["conditions"]
    assert cfg.reset_reason(rule, definition_of(rule, name="Renamed", severity="high")) is None
    relabelled = [{**first, "label": "Settlement broke"}, second]
    assert cfg.reset_reason(rule, definition_of(rule, conditions=relabelled)) is None
    widened = [{**first, "cel": 'application in ["settlement", "payouts"]'}, second]
    assert cfg.reset_reason(rule, definition_of(rule, conditions=widened)) == "logic_changed"
    assert cfg.reset_reason(rule, definition_of(rule, window_minutes=30)) == "logic_changed"
    added = [first, second, {"id": ids()[0], "label": "New", "cel": "true"}]
    assert cfg.reset_reason(rule, definition_of(rule, conditions=added)) == "logic_changed"
    regrouped = definition_of(rule, group_by=["site", "application"])
    assert cfg.reset_reason(rule, regrouped) == "grouping_changed"
    blocked = stored_rule(kafka_schema_blocked=True)
    assert cfg.reset_reason(blocked, definition_of(blocked, name="X")) == "logic_changed"
    assert cfg.reset_reason(blocked, definition_of(blocked, group_by=[])) == "grouping_changed"
    assert cfg.RESET_WARNINGS["logic_changed"].endswith("Reset reason: logic changed.")
    assert cfg.RESET_WARNINGS["grouping_changed"].endswith("Reset reason: grouping changed.")


def test_edited_conditions_keep_their_ids_by_id_or_label():
    """Requirements: REV-79; assistant 3 (rules); correlation 3 (condition identity)."""
    rule = stored_rule()
    first, second = rule["conditions"]
    result = cfg.submitted_conditions(
        rule["conditions"],
        [
            {"id": None, "label": "db LAG", "cel": "false"},
            {"id": first["id"], "label": "Renamed", "cel": first["cel"]},
            {"id": ids()[0], "label": "Other", "cel": "true"},
        ],
    )
    assert [item["id"] for item in result[:2]] == [second["id"], first["id"]]
    assert result[2]["id"] not in (first["id"], second["id"])
    rows = cfg.condition_rows(rule["conditions"], result)
    assert [(r["label"], r["kind"]) for r in rows] == [
        ("Condition name", "text"),
        ("db LAG", "cel_diff"),
        ("Condition name", "text"),
        ("Other (new)", "cel_diff"),
        ("Condition order", "text"),
    ]
    assert (rows[0]["old"], rows[0]["new"]) == ("DB lag", "db LAG")
    assert (rows[4]["old"], rows[4]["new"]) == ("Settlement failed, DB lag", "db LAG, Renamed")
    assert cfg.rule_unchanged(
        definition_of(rule), definition_of(rule, conditions=[first, result[0]])
    ) == [
        "name",
        "description",
        "Settlement failed condition",
        "window",
        "grouping",
        "severity",
        "turned on",
    ]


def test_rule_rows_label_the_mock_fields():
    """Requirements: REV-79; assistant 3 (rules) and 5."""
    rule = definition_of(stored_rule())
    first, second = rule["conditions"]
    edited = {
        **rule,
        "window_minutes": 30,
        "severity": "high",
        "conditions": [{**first, "cel": 'application in ["settlement"]'}, second],
    }
    rows = cfg.rule_rows(rule, edited)
    assert [(r["label"], r["kind"]) for r in rows] == [
        ("Creates", "severity"),
        ("Within", "text"),
        ("Settlement failed", "cel_diff"),
    ]
    assert (rows[1]["old"], rows[1]["new"]) == ("15 minutes", "30 minutes")
