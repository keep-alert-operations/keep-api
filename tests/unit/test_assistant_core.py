"""Requirements: REV-79, REV-84; assistant 4, 5, 9, 10, 11 and 12.

The assistant's turn loop, providers, admission and stream without a database: the
store is in memory and tools are scripted, the model is a local fake endpoint that
speaks both provider APIs.
"""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
import json
import logging
import threading
import time
from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from keep.assistant import blocks, operations, routes, runtime, tools, turn, views
from keep.assistant.operations.alerts import AssignArgs
from keep.assistant.providers import (
    AnthropicClient,
    ModelUnavailable,
    OpenAIClient,
    ToolCall,
    build_client,
)
from keep.config import ASSISTANT_PROVIDERS, AssistantEndpoint, Settings
from keep.observability.metrics import REGISTRY
from keep.shared.errors import AppError, unavailable

from assistant_fake_model import FakeModel, held, malformed, refuse, slow, text, tools as calls

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
ALERTS = [str(uuid4()) for _ in range(4)]
ME = str(uuid4())
SECRET_TEXT = "zebra-quartz-message"
SECRET_CEL = 'object == "zebra-quartz-cel"'
SECRET_MODEL = "zebra-quartz-model-text"
SECRET_KEY = "sk-zebra-quartz-key"


# In-memory store and scripted tools -------------------------------------------------


class MemoryStore:
    """The functions ``turn.finish`` uses, kept in memory."""

    CHAT_NOT_FOUND = ("not_found", "Chat unavailable.", 404)
    NEW_CHAT = "New chat"

    def __init__(self):
        self.messages, self.proposals, self.turn_states = [], [], []
        self.bodies = {}  # the user message's body by id, as finish leaves it
        self.wrote_again = False  # whether a later user message exists (REV-81)
        self.named = []  # (the name replaced, the new one)

    def now(self, conn):
        return NOW

    def message(self, conn, tenant, chat_id, message_id):
        if str(message_id) in self.bodies:
            body = self.bodies[str(message_id)]
            return {"id": message_id, "role": "user", "created_at": NOW, "body": body}
        return next((m for m in self.messages if str(m["id"]) == str(message_id)), None)

    def proposal(self, conn, tenant, principal, proposal_id, *, lock=False):
        return next(p for p in self.proposals if str(p["id"]) == str(proposal_id))

    def chat(self, conn, tenant, principal, chat_id, *, lock=False):
        return {"id": chat_id, "title": "Chat"}

    def insert_message(self, conn, tenant, chat_id, role, body, command_id=None):
        row = {
            "id": uuid4(),
            "role": role,
            "body": json.loads(json.dumps(body, default=str)),
            "command_id": command_id,
            "created_at": NOW,
        }
        self.messages.append(row)
        return row

    def insert_proposal(self, conn, tenant, chat_id, message_id, principal, title, document):
        row = {
            "id": uuid4(),
            "chat_id": chat_id,
            "message_id": message_id,
            "state": "pending",
            "title": title,
            "items": json.loads(json.dumps(document, default=str)),
            "created_at": NOW,
            "expires_at": NOW + timedelta(minutes=60),
            "decided_at": None,
        }
        self.proposals.append(row)
        return row

    def later_user_message(self, conn, tenant, chat_id, seq):
        return self.wrote_again

    def cancel_waiting(self, conn, tenant, chat_id, reason, *, proposal_id=None):
        cancelled = []
        for row in self.proposals:
            if row["state"] == "pending" and proposal_id in (None, row["id"]):
                row.update(state="cancelled", decided_at=NOW)
                row["items"]["cancelled_by"] = reason
                cancelled.append(row)
        return cancelled

    def update_body(self, conn, tenant, chat_id, message_id, body):
        self.turn_states.append(dict(body["turn"]))
        self.bodies[str(message_id)] = json.loads(json.dumps(body, default=str))

    def touch(self, conn, tenant, chat_id, title=None):
        pass

    def name_chat(self, conn, tenant, principal, chat_id, given, title):
        self.named.append((given, title))
        return True

    def stored(self):
        """What was stored, without generated ids and times."""
        return {
            "messages": [(m["role"], m["body"], bool(m["command_id"])) for m in self.messages],
            "proposals": [(p["title"], p["items"]) for p in self.proposals],
            "turns": [
                {k: v for k, v in state.items() if k not in ("assistant_message_id", "proposal_id")}
                for state in self.turn_states
            ],
        }


def proposal_document():
    return {
        "icon": "assign",
        "title": "Assign 4 alerts to you",
        "summary": None,
        "items": [
            {
                "index": index,
                "kind": "alert.assign",
                "target": {"type": "alert", "id": alert, "title": f"CPU {index}"},
                "fields": [
                    {"label": "Status", "kind": "status", "old": "firing", "new": "acknowledged"},
                    {
                        "label": "Owner",
                        "kind": "person",
                        "old": None,
                        "new": {"id": ME, "name": "Dana", "is_you": True},
                    },
                ],
                "command_id": "fixed",
                "expected_revision": "3",
                "payload": {"kind": "set_assignee", "value": ME},
                "before": {"assignee_id": None},
            }
            for index, alert in enumerate(ALERTS)
        ],
        "footnote": None,
        "actions": None,
        "undo_of": None,
        "plan": [],
    }


def scripted_tools(seen):
    def search(turn_, args):
        seen.append(("search_alerts", args.cel))
        rows = [
            {"id": alert, "title": f"CPU {i}", "status": "firing"} for i, alert in enumerate(ALERTS)
        ]
        return tools.Outcome({"total": 4, "alerts": rows}, refs=[("alert", a) for a in ALERTS])

    def show(turn_, args):
        items = [
            {"id": a, "title": "CPU", "severity": "error", "status": "firing"}
            for a in args.alert_ids
        ]
        return tools.Outcome({"shown": len(items)}, blocks=[blocks.results("alert", items)])

    def assign(turn_, args):
        seen.append(("propose_alert_assign", tuple(args.alert_ids)))
        return tools.Outcome({"prepared": True}, proposal=proposal_document())

    return {
        "search_alerts": tools.Tool(
            "search_alerts",
            "read",
            "Find alerts.",
            tools.SearchArgs,
            search,
            "Searching alerts",
            detail=lambda args: (args.cel, "cel"),
        ),
        "show_alerts": tools.Tool(
            "show_alerts", "display", "Show alerts.", tools.ShowAlertsArgs, show
        ),
        "propose_alert_assign": tools.Tool(
            "propose_alert_assign",
            "propose",
            "Assign.",
            AssignArgs,
            assign,
            "Preparing the change",
            minimum="edit",
        ),
    }


class FakeRequest:
    def __init__(self, disconnect_after=None):
        self.app = SimpleNamespace(
            state=SimpleNamespace(
                db=SimpleNamespace(transaction=lambda *a, **k: nullcontext(object())),
                settings=SimpleNamespace(alert_dismissal_enabled=True),
            )
        )
        self.checks, self.disconnect_after = 0, disconnect_after

    async def is_disconnected(self):
        self.checks += 1
        return self.disconnect_after is not None and self.checks > self.disconnect_after


def new_turn(request, *, role="edit", kind="specific", history=()):
    return turn.Turn(
        request=request,
        tenant_id=str(uuid4()),
        chat_id=str(uuid4()),
        actor={"id": ME, "display_name": "Dana"},
        role=role,
        tenant={"kind": kind, "name": "Payments"},
        command_id=str(uuid4()),
        user_message={
            "id": uuid4(),
            "role": "user",
            "created_at": NOW,
            "body": {
                "text": SECRET_TEXT,
                "context_label": "Alerts feed",
                "turn": {"state": "running"},
            },
        },
        screen={
            "section": "alerts",
            "feed": {"cel": SECRET_CEL, "q": "", "include_suppressed": False},
        },
        history=list(history) + [{"role": "user", "text": SECRET_TEXT}],
        known=set(),
    )


@pytest.fixture
def memory(monkeypatch):
    store = MemoryStore()
    monkeypatch.setattr(turn, "store", store)
    monkeypatch.setattr(turn, "authorize", lambda *a, **k: ({"id": ME}, None, "edit"))
    return store


@pytest.fixture
def scripted(monkeypatch):
    seen = []
    table = scripted_tools(seen)
    monkeypatch.setattr(turn, "available", lambda request, role: dict(table))
    return seen


def client_for(provider, fake):
    url = fake.url + "/v1" if provider == "openai" else fake.url
    return build_client(AssistantEndpoint(provider, url, "test-model", None, None))


def parse(events):
    parsed = []
    for chunk in events:
        if chunk.startswith(":"):
            parsed.append(("ping", None))
            continue
        name, data = chunk.strip().split("\n")
        parsed.append((name.removeprefix("event: "), json.loads(data.removeprefix("data: "))))
    return parsed


async def run_stream(request, turn_, client, *, slots=8):
    assistant = runtime.Assistant(client, slots=slots)
    admission = await assistant.admit(ME)
    running = turn.TurnStream(request, turn_, assistant, admission)
    chunks = [chunk async for chunk in running.events()]
    running.close()
    await client.close()
    return parse(chunks), assistant


def run(provider, script, *, request=None, role="edit", kind="specific"):
    request = request or FakeRequest()

    async def go():
        with FakeModel(script) as fake:
            events, assistant = await run_stream(
                request, new_turn(request, role=role, kind=kind), client_for(provider, fake)
            )
            return events, fake, assistant

    return asyncio.run(go())


CONVERSATION = [
    calls(("search_alerts", {"cel": SECRET_CEL})),
    calls(
        ("propose_alert_assign", {"alert_ids": ALERTS, "assignee_id": ME}),
        ("show_alerts", {"alert_ids": ALERTS}),
    ),
    text(
        f"I found 4 firing alerts, such as [[alert:{ALERTS[0]}|CPU 0]] and "
        f"[[incident:{uuid4()}|Unknown]].\n\n- Approve the card to assign them to you."
    ),
]


# A4: both SDKs store the same result -----------------------------------------------


def test_same_conversation_stores_the_same_result_with_both_providers(memory, scripted):
    """Requirements: REV-79; assistant 11 (A4)."""
    results = {}
    for provider in sorted(ASSISTANT_PROVIDERS):
        memory.__init__()
        events, fake, _ = run(provider, list(CONVERSATION))
        results[provider] = memory.stored()
        assert [name for name, _ in events] == [
            "turn",
            "step",
            "step",
            "step",
            "step",
            "message",
            "proposal",
            "done",
        ], provider
        paths = [path for path, _, _ in fake.requests]
        assert paths == (
            ["/v1/chat/completions"] * 3 if provider == "openai" else ["/v1/messages"] * 3
        )
        # The model saw the tools and the tool results of this turn as data.
        last = json.dumps(fake.requests[-1][2])
        assert '\\"tool\\":\\"search_alerts\\"' in last and "propose_alert_assign" in last
    assert results["openai"] == results["anthropic"]
    stored = results["openai"]
    assert [(t["state"], t["error"]) for t in stored["turns"]] == [("done", None)]
    ((role, body, _),) = stored["messages"]
    assert role == "assistant" and body["model_text"].startswith("I found 4 firing alerts")
    assert [step["state"] for step in body["steps"]] == ["done", "done"]
    assert body["steps"][0]["detail"] == SECRET_CEL and body["steps"][0]["detail_kind"] == "cel"
    paragraph = body["blocks"][0]["segments"]
    # A ref becomes a link only for an object a tool returned in this chat.
    assert {"text": "CPU 0", "ref": {"type": "alert", "id": ALERTS[0]}} in paragraph
    assert not any(seg.get("ref", {}).get("type") == "incident" for seg in paragraph)
    assert body["blocks"][1]["kind"] == "list"
    assert body["blocks"][2]["kind"] == "results"
    assert sorted(body["refs"]) == sorted(["alert", a] for a in ALERTS)
    ((title, document),) = stored["proposals"]
    assert title == "Assign 4 alerts to you" and len(document["items"]) == 4


def test_turn_without_tools_answers_and_stream_events_have_the_spec_shapes(memory, scripted):
    """Requirements: REV-79; assistant 5 (stream events, Message)."""
    events, _, _ = run(
        "openai", [calls(("search_alerts", {"cel": "true"})), text("Two paragraphs.\n\nSecond.")]
    )
    names = [name for name, _ in events]
    assert names[0] == "turn" and names[-1] == "done"
    turn_event = events[0][1]
    assert set(turn_event) == {"user_message"}
    assert set(turn_event["user_message"]) == {"id", "role", "created_at", "text", "context_label"}
    steps = [data for name, data in events if name == "step"]
    assert [s["state"] for s in steps] == ["running", "done"]
    assert set(steps[0]) == {"id", "state", "label", "detail", "detail_kind"}
    message = dict(events)["message"]["message"]
    assert set(message) == {"id", "role", "created_at", "steps", "blocks"}
    assert message["role"] == "assistant"
    assert [b["kind"] for b in message["blocks"]] == ["paragraph", "paragraph"]
    assert dict(events)["done"] == {}
    assert "proposal" not in names and "error" not in names


def run_first(provider, naming, **fields):
    """A chat's first turn, answered with "Two."; ``fields`` change the turn."""
    request = FakeRequest()

    async def go():
        with FakeModel([text("Two.")], naming) as fake:
            first = new_turn(request)
            first.given_name = SECRET_TEXT
            for key, value in fields.items():
                setattr(first, key, value)
            events, _ = await run_stream(request, first, client_for(provider, fake))
            return events, fake

    return asyncio.run(go())


@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_first_message_gets_the_chat_a_name_from_the_model(memory, scripted, provider):
    """Requirements: REV-84; assistant 4, 5 and 9. The call reads the message and the
    screen's label, and no tenant, user or alert IDs."""
    naming = calls(("name_chat", {"name": " “Disk alerts\non db-14”. "}))
    screen = {"section": "alerts", "selected_alert_ids": ALERTS}
    events, fake = run_first(provider, naming, screen=screen)
    assert memory.named == [(SECRET_TEXT, "Disk alerts on db-14")]
    assert dict(events)["chat"] == {"title": "Disk alerts on db-14"}
    assert events[-1][0] == "done" and "message" in dict(events)
    (asked,) = fake.named
    seen = json.dumps(asked)
    assert SECRET_TEXT in seen and "Alerts feed, 4 selected alerts" in seen
    assert not [part for part in (ME, "Dana", "Payments", *ALERTS) if part in seen]


@pytest.mark.parametrize(
    "naming",
    [
        refuse(503),
        malformed(),
        text("Disk alerts on db-14"),
        calls(("name_chat", {"name": " “” "})),
        calls(("name_chat", {"title": "Disk alerts"})),
        slow(3, calls(("name_chat", {"name": "Too late"}))),
    ],
    ids=["refused", "malformed", "no-call", "empty", "other-field", "slow"],
)
def test_chat_keeps_its_first_message_as_name_when_the_model_gives_none(
    memory, scripted, monkeypatch, naming
):
    """Requirements: REV-84; assistant 9 and 10. The answer arrives as without the call."""
    monkeypatch.setattr(turn.chat_name, "SECONDS", 1)
    events, fake = run_first("openai", naming)
    assert [name for name, _ in events if name != "ping"] == ["turn", "message", "done"]
    assert len(fake.named) == 1 and memory.named == []
    assert memory.turn_states[-1]["state"] == "done"


def test_oversized_proposal_event_is_truncated():
    """Requirements: REV-79; assistant 5 (proposal event over 60 KiB)."""
    small = {"id": "p1", "items": []}
    assert json.loads(turn.proposal_event(small).split("data: ")[1]) == {"proposal": small}
    large = {"id": "p1", "items": [{"text": "x" * 70000}]}
    data = json.loads(turn.proposal_event(large).split("data: ")[1])
    assert data == {"proposal_id": "p1", "truncated": True}


def test_proposal_event_names_the_cards_it_replaced_in_both_forms():
    """Requirements: REV-81; assistant 5 (`proposal` event `cancelled_proposal_ids`) and 6
    (one waiting card per chat)."""
    replaced = [str(uuid4())]
    small = {"id": "p1", "items": []}
    data = json.loads(turn.proposal_event(small, replaced).split("data: ")[1])
    assert data == {"proposal": small, "cancelled_proposal_ids": replaced}
    large = {"id": "p1", "items": [{"text": "x" * 70000}]}
    data = json.loads(turn.proposal_event(large, replaced).split("data: ")[1])
    assert data == {"proposal_id": "p1", "truncated": True, "cancelled_proposal_ids": replaced}
    # IDs that don't fit even the short form: the client rereads the chat anyway.
    many = [str(uuid4()) for _ in range(2000)]
    text = turn.proposal_event(large, many)
    assert len(text.encode()) <= turn.EVENT_LIMIT
    assert json.loads(text.split("data: ")[1]) == {"proposal_id": "p1", "truncated": True}


def test_large_display_blocks_are_trimmed_to_fit_the_stream(memory):
    """Requirements: REV-79; assistant 5 (events stay inside the stream's bound)."""
    many = [blocks.results("alert", [{"id": str(uuid4()), "title": "x" * 290}] * 20)] * 20
    kept = turn.fitted([], [{"kind": "paragraph", "segments": [{"text": "Hi"}]}] + many)
    assert kept[0]["kind"] == "paragraph"
    assert len(json.dumps({"steps": [], "blocks": kept})) <= turn.EVENT_LIMIT


# A13: closed tool set and never-list ----------------------------------------------


ALLOWED = {
    "search_alerts",
    "count_alerts",
    "get_alert",
    "read_selected_alerts",
    "list_incidents",
    "get_incident",
    "incident_report",
    "validate_cel",
    "list_maintenance",
    "get_maintenance",
    "test_maintenance",
    "list_presets",
    "get_preset",
    "list_dashboards",
    "get_dashboard",
    "list_rules",
    "get_rule",
    "rule_diagnostics",
    "test_rule",
    "find_people",
    "show_alerts",
    "show_incidents",
    "show_incident_report",
    "show_cel",
    "show_alert_history",
    "suggest_actions",
    "propose_alert_assign",
    "propose_alert_unassign",
    "propose_alert_resolve",
    "propose_alert_reopen",
    "propose_alert_dismiss",
    "propose_alert_end_dismissal",
    "propose_alert_note_add",
    "propose_alert_note_edit",
    "propose_incident_create",
    "propose_incident_edit",
    "propose_incident_assign",
    "propose_incident_investigate",
    "propose_incident_resolve",
    "propose_incident_reopen",
    "propose_incident_link_alerts",
    "propose_incident_unlink_alerts",
    "propose_incident_move_alerts",
    "propose_incident_note_add",
    "propose_incident_note_edit",
    "propose_incident_ticket",
    "propose_maintenance_create",
    "propose_maintenance_edit",
    "propose_maintenance_enable",
    "propose_maintenance_disable",
    "propose_preset_create",
    "propose_preset_edit",
    "propose_dashboard_create",
    "propose_dashboard_add_panel",
    "propose_dashboard_edit_panel",
    "propose_rule_create",
    "propose_rule_edit",
    "propose_rule_enable",
    "propose_rule_disable",
    # What the assistant knows about the user (REV-82, assistant 13).
    "remember",
    "forget",
    "use_habit",
}


def test_tool_set_is_closed_and_has_nothing_from_the_never_list():
    """Requirements: REV-79; assistant 3 and 10 (A13)."""
    names = set(tools.registry_names())
    # Exactly the approved set: a new tool must be added here on purpose.
    assert names == ALLOWED
    never = (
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
    assert not [name for name in names if any(word in name for word in never)]


def test_viewers_get_no_change_tools():
    """Requirements: REV-79; assistant 1 (A10)."""
    request = FakeRequest()
    viewer = tools.available(request, "view")
    editor = tools.available(request, "edit")
    assert not [name for name in viewer if name.startswith("propose_")]
    assert "find_people" not in viewer
    assert {"propose_alert_assign", "propose_alert_note_edit"} <= set(editor)
    request.app.state.settings.alert_dismissal_enabled = False
    assert "propose_alert_dismiss" not in tools.available(request, "admin")


def value(metric, **labels):
    return REGISTRY.get_sample_value(metric, labels) or 0.0


def test_unknown_or_forbidden_tool_is_refused_inside_the_turn(memory, scripted, monkeypatch):
    """Requirements: REV-79; assistant 10 (A13): refused in-turn, nothing written."""
    table = scripted_tools(scripted)
    table.pop("propose_alert_assign")  # as for a viewer
    monkeypatch.setattr(turn, "available", lambda request, role: dict(table))
    refused = value("keep_assistant_tool_calls_total", tool="refused")
    events, fake, _ = run(
        "anthropic",
        [
            calls(
                ("delete_alert", {"alert_id": ALERTS[0]}),
                ("propose_alert_assign", {"alert_ids": ALERTS, "assignee_id": ME}),
            ),
            text("I can't do that here."),
        ],
        role="view",
    )
    assert "proposal" not in [name for name, _ in events]
    assert memory.proposals == []
    assert scripted == []  # no tool ran
    assert value("keep_assistant_tool_calls_total", tool="refused") == refused + 1
    results = [
        block["content"]
        for message in fake.requests[-1][2]["messages"]
        if isinstance(message["content"], list)
        for block in message["content"]
        if block.get("type") == "tool_result"
    ]
    assert len(results) == 2 and all("error" in json.loads(result) for result in results)


def test_invalid_tool_arguments_go_back_to_the_model(memory, scripted):
    """Requirements: REV-79; assistant 6 (typed arguments)."""
    events, fake, _ = run(
        "openai",
        [
            calls(("propose_alert_assign", {"alert_ids": ["nope"], "assignee_id": ME})),
            text("Sorry."),
        ],
    )
    assert memory.proposals == [] and scripted == []
    tool_messages = [m for m in fake.requests[-1][2]["messages"] if m["role"] == "tool"]
    assert "Invalid arguments: alert_ids" in tool_messages[0]["content"]


def test_one_proposal_per_message(memory, scripted):
    """Requirements: REV-79; assistant 4 (at most one change per message)."""
    args = {"alert_ids": ALERTS, "assignee_id": ME}
    events, fake, _ = run(
        "openai",
        [calls(("propose_alert_assign", args), ("propose_alert_assign", args)), text("Ready.")],
    )
    assert len(memory.proposals) == 1
    assert [name for name, _ in events].count("proposal") == 1


# A14: failures contained ---------------------------------------------------------


@pytest.mark.parametrize("reply", [refuse(500), refuse(429), malformed()])
@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_model_down_ends_the_stream_with_model_unavailable(memory, scripted, provider, reply):
    """Requirements: REV-79; assistant 10 (A14)."""
    events, _, _ = run(provider, [reply])
    assert [name for name, _ in events] == ["turn", "error", "done"]
    assert dict(events)["error"]["code"] == "assistant_model_unavailable"
    assert dict(events)["error"]["message"]
    assert memory.turn_states[-1]["state"] == "failed"
    assert memory.turn_states[-1]["error"] == "assistant_model_unavailable"
    assert memory.messages == []  # the user message stays; no reply is stored


@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_empty_last_reply_keeps_the_answer_written_next_to_a_tool_call(memory, scripted, provider):
    """Requirements: REV-79; assistant 4 and 10 (A14).

    A model can write its answer next to a display tool call and then end the turn
    with an empty reply (Claude Haiku 5.5 does); the answer is that text.
    """
    events, fake, _ = run(
        provider,
        [
            calls(("search_alerts", {"cel": "true"})),
            calls(("show_alerts", {"alert_ids": ALERTS}), text="4 alerts are firing."),
            text(""),
        ],
    )
    assert [name for name, _ in events] == ["turn", "step", "step", "message", "done"]
    ((role, body, _),) = memory.stored()["messages"]
    assert role == "assistant"
    assert body["model_text"] == "4 alerts are firing."
    assert memory.turn_states[-1]["state"] == "done"
    assert memory.turn_states[-1]["error"] is None
    assert len(fake.requests) == 3


@pytest.mark.parametrize(
    "script",
    [[text("")], [calls(("search_alerts", {"cel": "true"})), text("")]],
    ids=["empty first reply", "empty reply after a tool call"],
)
@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_turn_without_any_model_text_ends_with_model_unavailable(
    memory, scripted, provider, script
):
    """Requirements: REV-79; assistant 4 and 10 (A14): a turn in which the model writes
    no text at all is a malformed answer."""
    events, _, _ = run(provider, script)
    names = [name for name, _ in events]
    assert names[0] == "turn" and names[-2:] == ["error", "done"]
    assert dict(events)["error"]["code"] == "assistant_model_unavailable"
    assert memory.turn_states[-1]["state"] == "failed"
    assert memory.turn_states[-1]["error"] == "assistant_model_unavailable"


@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_malformed_last_reply_is_not_an_empty_one(memory, scripted, provider):
    """Requirements: REV-79; assistant 4 and 10 (A14).

    Only a well-formed empty reply keeps the text written before it. A body that is
    not the API's shape ends the turn with the model unavailable.
    """
    events, _, _ = run(
        provider,
        [
            calls(("show_alerts", {"alert_ids": ALERTS}), text="Let me look."),
            malformed(),
        ],
    )
    assert [name for name, _ in events][-2:] == ["error", "done"]
    assert dict(events)["error"]["code"] == "assistant_model_unavailable"
    assert memory.turn_states[-1]["error"] == "assistant_model_unavailable"
    assert memory.messages == []


def test_slow_model_call_is_cut_at_its_limit(memory, scripted, monkeypatch):
    """Requirements: REV-79; assistant 4 (60 s per model call; scaled down)."""
    monkeypatch.setattr(turn, "MODEL_CALL_SECONDS", 0.3)
    events, _, _ = run("openai", [slow(2, text("late"))])
    assert dict(events)["error"]["code"] == "assistant_model_unavailable"


def test_turn_budget_ends_with_timeout_and_keeps_finished_steps(memory, scripted, monkeypatch):
    """Requirements: REV-79; assistant 4 and 10 (90 s per turn; scaled down)."""
    monkeypatch.setattr(turn, "TURN_SECONDS", 1.0)
    events, _, _ = run(
        "anthropic", [calls(("search_alerts", {"cel": "true"})), slow(3, text("late"))]
    )
    assert dict(events)["error"]["code"] == "assistant_timeout"
    ((role, body, _),) = memory.stored()["messages"]
    assert [step["state"] for step in body["steps"]] == ["done"]
    assert memory.turn_states[-1]["error"] == "assistant_timeout"


def test_more_than_twelve_tool_calls_ends_with_tool_limit(memory, scripted):
    """Requirements: REV-79; assistant 4 and 10."""
    many = [calls(("search_alerts", {"cel": "true"})) for _ in range(13)]
    events, _, _ = run("openai", many)
    assert dict(events)["error"]["code"] == "assistant_tool_limit"
    assert len(scripted) == 12


def test_pings_are_sent_while_the_model_thinks(memory, scripted, monkeypatch):
    """Requirements: REV-79; assistant 5 (``: ping`` every 15 s; scaled down)."""
    monkeypatch.setattr(turn, "PING_SECONDS", 0)
    events, _, _ = run("openai", [slow(1.5, text("Here."))])
    assert ("ping", None) in events
    assert [name for name, _ in events if name != "ping"] == ["turn", "message", "done"]


def test_client_leaving_cancels_the_turn(memory, scripted):
    """Requirements: REV-79; assistant 4 (the turn ends with the request)."""
    request = FakeRequest(disconnect_after=0)
    events, _, assistant = run("openai", [slow(3, text("late"))], request=request)
    assert [name for name, _ in events] == ["turn"]
    assert memory.turn_states[-1]["state"] == "cancelled"
    assert not assistant.is_running(ME)


def test_client_leaving_while_the_reply_is_stored_finishes_the_turn_once(memory, scripted):
    """Requirements: REV-79; assistant 4 and 5 (the turn ends with the request; a
    retried message replays the stored turn)."""
    storing, left = threading.Event(), threading.Event()

    class Leaving(FakeRequest):
        async def is_disconnected(self):
            if storing.is_set():
                left.set()
            return left.is_set()

    insert = memory.insert_proposal

    def slow_insert(*args, **kwargs):
        # The reply's unit is still committing when the client goes away.
        storing.set()
        left.wait(5)
        time.sleep(0.3)  # the cancellation reaches the turn before the unit returns
        return insert(*args, **kwargs)

    memory.insert_proposal = slow_insert
    events, _, assistant = run("openai", list(CONVERSATION), request=Leaving())
    assert "message" not in [name for name, _ in events]
    assert not assistant.is_running(ME)
    # The reply and its proposal are stored once, and the turn is finished once.
    assert [m["role"] for m in memory.messages] == ["assistant"]
    assert len(memory.proposals) == 1
    assert [state["state"] for state in memory.turn_states] == ["done"]
    (user_id,) = memory.bodies
    stored = {"data": {"message_id": user_id}}
    replayed = parse(turn.replay_events(None, "tenant", ME, "chat", stored))
    assert [name for name, _ in replayed] == [
        "turn",
        "step",
        "step",
        "step",
        "step",
        "message",
        "proposal",
        "done",
    ]
    assert dict(replayed)["message"]["message"]["id"] == str(memory.messages[0]["id"])
    assert dict(replayed)["proposal"]["proposal"]["id"] == str(memory.proposals[0]["id"])


def test_history_starts_with_a_user_message_and_keeps_tool_calls_with_their_results(
    monkeypatch,
):
    """Requirements: REV-79; assistant 4 (the model sees the chat's last 20 messages)
    and 11 (both providers)."""
    rows = []
    for index in range(11):
        rows.append({"id": uuid4(), "role": "user", "body": {"text": f"question {index}"}})
        rows.append({"id": uuid4(), "role": "assistant", "body": {"model_text": f"answer {index}"}})
    rows.append({"id": uuid4(), "role": "user", "body": {"text": "new question"}})
    monkeypatch.setattr(
        turn,
        "store",
        SimpleNamespace(
            messages=lambda conn, tenant, chat_id, *, last=None: rows[-last:],
            proposals=lambda conn, tenant, chat_id: [],
            now=lambda conn: NOW,
        ),
    )
    history = turn._history(None, "tenant", "chat")
    # The last 20 stored messages begin with "answer 1"; its question is gone.
    assert history[0] == {"role": "user", "text": "question 2"}
    assert history[-1] == {"role": "user", "text": "new question"} and len(history) == 19
    call = ToolCall("toolu_1", "search_alerts", {"cel": "true"})
    messages = history + [
        {"role": "assistant", "text": "", "tool_calls": [call]},
        {"role": "tool", "id": call.id, "name": call.name, "content": "{}"},
    ]
    wire = AnthropicClient.wire_messages(messages)
    assert wire[0]["role"] == "user"
    assert all(a["role"] != b["role"] for a, b in zip(wire, wire[1:]))
    for previous, message in zip(wire, wire[1:]):
        used = {block["id"] for block in previous["content"] if block["type"] == "tool_use"}
        for block in message["content"]:
            if block["type"] == "tool_result":
                assert block["tool_use_id"] in used
    assert [m["role"] for m in OpenAIClient.wire_messages("system", messages)[:2]] == [
        "system",
        "user",
    ]


def test_admission_limits_turns_per_user_and_per_process():
    """Requirements: REV-79; assistant 4 (A14: 429 busy, 409 running)."""

    async def go():
        assistant = runtime.Assistant(SimpleNamespace(provider="openai"), slots=1, slot_wait=0.1)
        first = await assistant.admit(ME)
        with pytest.raises(AppError) as running:
            await assistant.admit(ME)
        assert (running.value.code, running.value.status) == ("assistant_turn_running", 409)
        with pytest.raises(AppError) as busy:
            await assistant.admit(str(uuid4()))
        assert (busy.value.code, busy.value.status) == ("assistant_busy", 429)
        first.release()
        first.release()  # idempotent
        (await assistant.admit(str(uuid4()))).release()
        assert assistant.slots._value == 1

    asyncio.run(go())


def test_defaults_match_the_spec():
    """Requirements: REV-79; assistant 4."""
    assert (turn.TURN_SECONDS, turn.MAX_TOOL_CALLS, turn.PING_SECONDS) == (90, 12, 15)
    assert turn.MODEL_CALL_SECONDS == 60 and turn.HISTORY == 20 and turn.DB_SECONDS == 10
    assert (runtime.SLOTS, runtime.SLOT_WAIT_SECONDS) == (8, 3)
    assert routes.MAX_MESSAGE == 4000
    assert operations.MAX_ITEMS == 100


# Routes before the database: off, validation ------------------------------------


@contextmanager
def app_client(assistant, role="edit"):
    from keep.http import create_http_app
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(app):
        yield

    app = create_http_app(lifespan, product=True)
    app.include_router(routes.router)
    app.state.assistant = assistant
    app.state.db = SimpleNamespace(transaction=lambda *a, **k: nullcontext(object()))
    app.state.settings = Settings(
        database_url="unused",
        wrapping_key=base64.b64encode(b"k" * 32).decode(),
        wrapping_key_id="test",
        deployment_epoch="test",
        public_origin="https://app.test",
    )
    original = routes.authorize
    routes.authorize = lambda *a, **k: ({"id": ME}, None, role)
    try:
        with TestClient(app, base_url="https://app.test") as client:
            yield client
    finally:
        routes.authorize = original


TENANT = str(uuid4())
BASE = f"/api/tenants/{TENANT}/assistant"


def test_off_answers_status_and_503_elsewhere():
    """Requirements: REV-79; assistant 5 and 11 (A3)."""
    with app_client(None, role="view") as client:
        status = client.get(f"{BASE}/status")
        assert status.status_code == 200
        assert status.json()["data"] == {"enabled": False, "provider": None, "can_change": False}
        command = {"command_id": str(uuid4())}
        message = {**command, "text": "hi", "context": {"section": "alerts"}}
        some = str(uuid4())
        for method, path, body in [
            ("get", "/chats", None),
            ("post", "/chats", command),
            ("get", f"/chats/{some}", None),
            ("post", f"/chats/{some}/messages", message),
            ("post", f"/proposals/{some}/approve", command),
            ("post", f"/proposals/{some}/cancel", command),
            ("post", f"/proposals/{some}/prepare-again", command),
            ("post", f"/proposals/{some}/undo", command),
        ]:
            answer = client.request(method.upper(), BASE + path, json=body)
            assert answer.status_code == 503, path
            assert answer.json()["error"]["code"] == "assistant_not_configured"
            assert answer.headers["cache-control"] == "private, no-store"


def test_status_names_the_provider_and_whether_the_user_can_change():
    """Requirements: REV-79; assistant 5."""
    assistant = runtime.Assistant(SimpleNamespace(provider="anthropic"))
    with app_client(assistant, role="edit") as client:
        assert client.get(f"{BASE}/status").json()["data"] == {
            "enabled": True,
            "provider": "anthropic",
            "can_change": True,
        }


@pytest.mark.parametrize("text_value", ["", "   ", "x" * 4001], ids=["empty", "blank", "over-4000"])
def test_message_text_is_1_to_4000_characters(text_value):
    """Requirements: REV-79; assistant 4 (A14: 422)."""
    assistant = runtime.Assistant(SimpleNamespace(provider="openai"))
    with app_client(assistant) as client:
        answer = client.post(
            f"{BASE}/chats/{uuid4()}/messages",
            json={"command_id": str(uuid4()), "text": text_value, "context": {"section": "alerts"}},
        )
        assert answer.status_code == 422


def test_message_context_is_closed():
    """Requirements: REV-79; assistant 5 (context shape)."""
    assistant = runtime.Assistant(SimpleNamespace(provider="openai"))
    with app_client(assistant) as client:
        for context in [
            {"section": "billing"},
            {"section": "alerts", "alert_id": "x"},
            {"section": "alerts", "extra": 1},
        ]:
            answer = client.post(
                f"{BASE}/chats/{uuid4()}/messages",
                json={"command_id": str(uuid4()), "text": "hi", "context": context},
            )
            assert answer.status_code == 422, context


# A14 through the route: a full process, and the rest of Keep keeps answering ---------


def turns_in_memory(monkeypatch):
    """Message POSTs run the real route with the turn kept in memory. Each chat
    belongs to its own person, so every turn is admitted for a different user."""
    people = {}

    def lookup(request, tenant, chat_id, body):
        return {"id": people.setdefault(chat_id, str(uuid4()))}, None

    def begin(request, tenant, chat_id, body):
        started = new_turn(request)
        started.chat_id = chat_id
        started.actor = {"id": people[chat_id], "display_name": "Dana"}
        return started

    monkeypatch.setattr(turn, "lookup", lookup)
    monkeypatch.setattr(turn, "begin", begin)


def send_message(client):
    return client.post(
        f"{BASE}/chats/{uuid4()}/messages",
        json={"command_id": str(uuid4()), "text": "hi", "context": {"section": "alerts"}},
    )


def wait_for(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.02)


def test_ninth_concurrent_turn_answers_429_busy_with_retry_after_10(memory, scripted, monkeypatch):
    """Requirements: REV-79; assistant 4 and 10; reliability operations 10 (A14: 429
    busy, Retry-After 10; the 3-second wait for a slot is scaled down)."""
    turns_in_memory(monkeypatch)
    full = runtime.SLOTS
    gate = threading.Event()  # the model answers only once the ninth has been refused
    with FakeModel([held(gate, text("Here.")) for _ in range(full)]) as fake:
        assistant = runtime.Assistant(client_for("openai", fake), slot_wait=0.3)
        with app_client(assistant) as client, ThreadPoolExecutor(full) as pool:
            try:
                running = [pool.submit(send_message, client) for _ in range(full)]
                # Every admitted turn is waiting on the model, holding its slot.
                wait_for(lambda: len(fake.requests) == full, seconds=30)
                started = time.monotonic()
                ninth = send_message(client)
                waited = time.monotonic() - started
                assert not any(answer.done() for answer in running)
            finally:
                gate.set()
            finished = [answer.result(timeout=30) for answer in running]
            client.portal.call(assistant.close)
    assert ninth.status_code == 429
    assert ninth.json()["error"]["code"] == "assistant_busy"
    assert ninth.headers["retry-after"] == "10"
    assert ninth.json()["error"]["retry_after_seconds"] == 10
    assert waited >= 0.3  # it waited for a slot before giving up
    assert len(fake.requests) == full  # the ninth never reached the model
    for answer in finished:
        assert answer.status_code == 200
        assert [name for name, _ in parse(answer.text.split("\n\n")[:-1])] == [
            "turn",
            "message",
            "done",
        ]
    assert [state["state"] for state in memory.turn_states] == ["done"] * full
    assert assistant.slots._value == full and not assistant.running


def test_other_routes_answer_while_a_turn_waits_on_a_slow_model(memory, scripted, monkeypatch):
    """Requirements: REV-79; assistant 4 and 10 (A14: other routes keep answering)."""
    turns_in_memory(monkeypatch)
    gate = threading.Event()  # the model answers only after the other routes did
    with FakeModel([held(gate, text("Here."))]) as fake:
        assistant = runtime.Assistant(client_for("openai", fake))
        with app_client(assistant) as client, ThreadPoolExecutor(1) as pool:
            try:
                pending = pool.submit(send_message, client)
                wait_for(lambda: fake.requests, seconds=30)  # the turn is in its model call
                answers, took = {}, {}
                for path in (f"{BASE}/status", "/livez"):
                    started = time.monotonic()
                    answers[path] = client.get(path)
                    took[path] = time.monotonic() - started
                assert not pending.done()  # the turn was still waiting meanwhile
            finally:
                gate.set()
            turned = pending.result(timeout=30)
            client.portal.call(assistant.close)
    assert answers[f"{BASE}/status"].status_code == 200
    assert answers[f"{BASE}/status"].json()["data"]["enabled"] is True
    assert answers["/livez"].json() == {"status": "alive"}
    assert max(took.values()) < 1, took
    assert turned.status_code == 200
    assert [name for name, _ in parse(turned.text.split("\n\n")[:-1])] == [
        "turn",
        "message",
        "done",
    ]


# Configuration and the providers -------------------------------------------------


def settings(**values):
    base = dict(
        assistant_provider=None,
        assistant_url=None,
        assistant_model=None,
        assistant_api_key=None,
        assistant_ca_file=None,
        environment="development",
    )
    base.update(values)
    return SimpleNamespace(**base)


def test_unset_settings_leave_the_assistant_off_quietly(caplog):
    """Requirements: REV-79; assistant 11 (A3)."""
    with caplog.at_level(logging.WARNING, logger="keep.assistant"):
        assert runtime.configure(settings()) is None
    assert caplog.records == []


def test_unusable_setting_logs_one_warning_without_its_value(caplog):
    """Requirements: REV-79; assistant 11 (A3, A15)."""
    secret_url = "ftp://zebra-quartz-host.example/v1"
    with caplog.at_level(logging.WARNING, logger="keep.assistant"):
        result = runtime.configure(
            settings(
                assistant_provider="openai",
                assistant_url=SecretStr(secret_url),
                assistant_model="m",
                assistant_api_key=SecretStr(SECRET_KEY),
            )
        )
    assert result is None
    assert len(caplog.records) == 1
    assert "KEEP_ASSISTANT_URL" in caplog.records[0].getMessage()
    assert "zebra" not in caplog.text


@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_configured_assistant_uses_the_provider_with_the_key(provider):
    """Requirements: REV-79; assistant 11 (no retries, no redirects, explicit key)."""

    async def go():
        with FakeModel([text("Hello.")]) as fake:
            url = fake.url + "/v1" if provider == "openai" else fake.url
            assistant = runtime.configure(
                settings(
                    assistant_provider=provider,
                    assistant_url=SecretStr(url),
                    assistant_model="test-model",
                    assistant_api_key=SecretStr(SECRET_KEY),
                )
            )
            assert assistant.provider == provider
            assert assistant.client.http.follow_redirects is False
            reply = await assistant.client.complete(
                "system", [{"role": "user", "text": "hi"}], [], timeout=5
            )
            await assistant.close()
            return reply, fake.requests

    reply, requests = asyncio.run(go())
    assert reply.text == "Hello." and reply.tool_calls == ()
    ((path, headers, body),) = requests
    headers = {k.lower(): v for k, v in headers.items()}
    # Both SDKs send the configured key as a bearer credential.
    assert headers["authorization"] == f"Bearer {SECRET_KEY}"
    if provider == "openai":
        assert body["messages"][0] == {"role": "system", "content": "system"}
    else:
        assert "anthropic-version" in headers
        assert body["system"] == "system"
    assert body["model"] == "test-model"


@pytest.mark.parametrize("provider", sorted(ASSISTANT_PROVIDERS))
def test_refused_call_is_not_retried(provider):
    """Requirements: REV-79; assistant 11 (SDK retries are off)."""

    async def go():
        with FakeModel([refuse(503), text("second")]) as fake:
            client = client_for(provider, fake)
            with pytest.raises(ModelUnavailable):
                await client.complete("s", [{"role": "user", "text": "hi"}], [], timeout=5)
            await client.close()
            return len(fake.requests)

    assert asyncio.run(go()) == 1


# A15: nothing sensitive logged; closed metric labels ---------------------------------


def test_turn_logs_carry_no_text_cel_or_secrets_and_metrics_are_closed(
    memory, scripted, caplog, strict_log_events
):
    """Requirements: REV-79; assistant 12; observability 4 and 7 (A15)."""
    conversation = [
        calls(("search_alerts", {"cel": SECRET_CEL})),
        text(SECRET_MODEL),
    ]
    with caplog.at_level(logging.DEBUG):
        events, _, _ = run("openai", conversation)
        run("anthropic", [refuse(500)])
    assert dict(events)["message"]
    turns = [r for r in caplog.records if getattr(r, "keep_event", None) == "assistant_turn"]
    assert len(turns) == 2
    assert {r.keep_fields["outcome"] for r in turns} == {"answered", "failed"}
    failed = next(r for r in turns if r.keep_fields["outcome"] == "failed")
    assert failed.keep_fields["error_code"] == "assistant_model_unavailable"
    assert failed.keep_outcome == "failure"
    everything = caplog.text + json.dumps(
        [getattr(r, "keep_fields", None) for r in caplog.records], default=str
    )
    for secret in (SECRET_TEXT, "zebra-quartz-cel", SECRET_MODEL, "127.0.0.1", "Dana"):
        assert secret not in everything, secret
    allowed = {
        "keep_assistant_turns_total": ("outcome", {"answered", "proposed", "cancelled", "failed"}),
        "keep_assistant_model_seconds": ("provider", set(ASSISTANT_PROVIDERS)),
        "keep_assistant_tool_calls_total": ("tool", set(tools.registry_names()) | {"refused"}),
        "keep_assistant_items_total": ("outcome", {"applied", "not_applied"}),
    }
    seen = set()
    # The review service's own metrics (REV-82), here when its tests ran before.
    review = {
        "keep_assistant_problems",
        "keep_assistant_chats_waiting",
        "keep_assistant_oldest_wait_seconds",
        "keep_assistant_entries_refused",
    }
    for family in REGISTRY.collect():
        if not family.name.startswith("keep_assistant") or family.name in review:
            continue
        for sample in family.samples:
            if sample.name.endswith("_created"):
                continue
            name = next(n for n in allowed if sample.name.startswith(n.removesuffix("_total")))
            label, values = allowed[name]
            labels = {k: v for k, v in sample.labels.items() if k != "le"}
            assert set(labels) == {label}, sample
            assert labels[label] in values, sample
            seen.add(name)
    assert {
        "keep_assistant_turns_total",
        "keep_assistant_model_seconds",
        "keep_assistant_tool_calls_total",
    } <= seen


# Blocks and views ---------------------------------------------------------------


def test_model_text_becomes_paragraphs_and_lists_without_markup():
    """Requirements: REV-79; assistant 4 (plain text; refs only for known objects)."""
    alert = str(uuid4())
    result = blocks.text_blocks(
        f"<b>Hi</b> [[alert:{alert}|CPU]]\n\n- one\n- [[alert:{uuid4()}|other]]\n\nend",
        {("alert", alert)},
    )
    assert [b["kind"] for b in result] == ["paragraph", "list", "paragraph"]
    assert result[0]["segments"] == [
        {"text": "<b>Hi</b> "},
        {"text": "CPU", "ref": {"type": "alert", "id": alert}},
    ]
    assert result[1]["items"][1] == [{"text": "other"}]


def test_pending_proposal_past_expiry_reads_expired_and_approving_never_expires():
    """Requirements: REV-79; assistant 6 (A12)."""
    row = {
        "id": uuid4(),
        "chat_id": uuid4(),
        "message_id": uuid4(),
        "state": "pending",
        "title": "t",
        "items": proposal_document(),
        "created_at": NOW,
        "expires_at": NOW + timedelta(minutes=60),
        "decided_at": None,
    }
    later = NOW + timedelta(minutes=61)
    assert views.state_of(row, NOW) == "pending"
    expired = views.proposal(row, later)
    assert expired["state"] == "expired" and expired["decided_at"].startswith("2026-12-07T13:00")
    assert views.state_of({**row, "state": "approving"}, later) == "approving"
    view = views.proposal(row, NOW)
    assert set(view) == {
        "id",
        "chat_id",
        "message_id",
        "state",
        "title",
        "icon",
        "created_at",
        "expires_at",
        "items",
        "can_undo",
    }
    assert set(view["items"][0]) == {"index", "kind", "target", "fields"}  # internals hidden


def test_turn_event_names_the_cancelled_proposals_by_id_and_replays_them(memory):
    """Requirements: REV-81; assistant 5 (`turn` event) and 6 (a new message cancels the
    waiting change)."""
    cancelled = [str(uuid4()) for _ in range(2)]
    user = {
        "id": uuid4(),
        "role": "user",
        "created_at": NOW,
        "body": {
            "text": "make it 20 minutes",
            "turn": {"state": "done", "cancelled_proposal_ids": cancelled},
        },
    }
    name, data = parse([turn.turn_event(user)])[0]
    assert name == "turn" and data["cancelled_proposal_ids"] == cancelled
    assert set(data) == {"user_message", "cancelled_proposal_ids"}  # IDs, not the cards
    plain = {**user, "body": {"text": "hello", "turn": {"state": "done"}}}
    assert set(parse([turn.turn_event(plain)])[0][1]) == {"user_message"}
    # A retried message replays the same turn event from the stored message.
    memory.bodies[str(user["id"])] = user["body"]
    replayed = parse(
        turn.replay_events(None, "tenant", ME, "chat", {"data": {"message_id": str(user["id"])}})
    )
    assert replayed[0] == (name, data)
    # IDs that would take the event past the stream's frame bound: the client rereads.
    many = {**user, "body": {"text": "\U0001f600" * 4000, "turn": {"state": "done"}}}
    many["body"]["turn"]["cancelled_proposal_ids"] = [str(uuid4()) for _ in range(600)]
    text = turn.turn_event(many)
    assert len(text.encode()) <= turn.EVENT_LIMIT
    data = parse([text])[0][1]
    assert data["cancelled_proposals_truncated"] is True
    assert "cancelled_proposal_ids" not in data


def test_card_of_a_turn_that_ends_after_a_later_message_is_born_cancelled(memory, scripted):
    """Requirements: REV-81; assistant 6 (two tabs never leave two cards waiting)."""
    memory.wrote_again = True
    events, _, _ = run("openai", list(CONVERSATION))
    proposal = dict(events)["proposal"]["proposal"]
    assert proposal["state"] == "cancelled" and proposal["cancelled_by"] == "message"
    assert memory.proposals[0]["state"] == "cancelled"
    memory.__init__()
    events, _, _ = run("openai", list(CONVERSATION))
    proposal = dict(events)["proposal"]["proposal"]
    assert proposal["state"] == "pending" and "cancelled_by" not in proposal


def test_card_of_a_turn_replaces_the_card_prepared_again_while_it_ran(memory, scripted):
    """Requirements: REV-81; assistant 6 (one waiting card per chat): Prepare again
    pressed during the turn stored a waiting card; the turn's card replaces it, its
    `proposal` event names it, and the turn keeps the IDs for a replay."""
    waiting = memory.insert_proposal(None, "t", "chat", uuid4(), ME, "Rule", proposal_document())
    events, _, _ = run("openai", list(CONVERSATION))
    data = dict(events)["proposal"]
    assert data["proposal"]["state"] == "pending" and "cancelled_by" not in data["proposal"]
    assert data["cancelled_proposal_ids"] == [str(waiting["id"])]
    assert waiting["state"] == "cancelled" and waiting["items"]["cancelled_by"] == "newer_change"
    assert memory.turn_states[-1]["replaced_proposal_ids"] == [str(waiting["id"])]
    # Nothing waited: the event and the turn carry no IDs.
    memory.__init__()
    events, _, _ = run("openai", list(CONVERSATION))
    assert "cancelled_proposal_ids" not in dict(events)["proposal"]
    assert "replaced_proposal_ids" not in memory.turn_states[-1]


def test_replayed_turn_names_the_replaced_cards_in_its_proposal_event(memory):
    """Requirements: REV-81; assistant 5 (a retried message replays the same events)."""
    card = memory.insert_proposal(None, "t", "chat", uuid4(), ME, "Rule", proposal_document())
    replaced = [str(uuid4())]
    user_id = uuid4()
    memory.bodies[str(user_id)] = {
        "text": "make it 20 minutes",
        "turn": {
            "state": "done",
            "proposal_id": str(card["id"]),
            "replaced_proposal_ids": replaced,
        },
    }
    replayed = parse(
        turn.replay_events(None, "tenant", ME, "chat", {"data": {"message_id": str(user_id)}})
    )
    proposal = dict(replayed)["proposal"]
    assert proposal["cancelled_proposal_ids"] == replaced
    assert proposal["proposal"]["id"] == str(card["id"])


def test_model_sees_a_change_cancelled_by_a_new_message_apart_from_a_cancelled_one(
    monkeypatch,
):
    """Requirements: REV-81; assistant 4 (history) and 6."""
    flags = (
        {"cancelled_by": "message"},
        {},  # the Cancel button
        {"cancelled_by": "newer_change"},
        {"cancelled_by_message": True},  # stored by the first REV-81 build
    )
    rows = [{"id": uuid4(), "role": "user", "body": {"text": "create the rule"}}]
    proposals = []
    for flag in flags:
        message_id = uuid4()
        rows.append({"id": message_id, "role": "assistant", "body": {"model_text": "Ready."}})
        rows.append({"id": uuid4(), "role": "user", "body": {"text": "make it 20 minutes"}})
        document = {**proposal_document(), **flag}
        proposals.append(
            {
                "id": uuid4(),
                "message_id": message_id,
                "state": "cancelled",
                "title": "Create rule",
                "items": document,
                "expires_at": NOW + timedelta(minutes=60),
            }
        )
    monkeypatch.setattr(
        turn,
        "store",
        SimpleNamespace(
            messages=lambda conn, tenant, chat_id, *, last=None: rows,
            proposals=lambda conn, tenant, chat_id: proposals,
            now=lambda conn: NOW,
        ),
    )
    texts = [entry["text"] for entry in turn._history(None, "tenant", "chat")]
    assert "[Prepared change: Create rule (cancelled when the user wrote again)]" in texts[1]
    assert texts[3].endswith("[Prepared change: Create rule (cancelled)]")
    assert texts[5].endswith("[Prepared change: Create rule (replaced by a newer change)]")
    assert texts[7].endswith("[Prepared change: Create rule (cancelled when the user wrote again)]")


def test_proposal_view_says_why_keep_cancelled_it():
    """Requirements: REV-81; assistant 5 (Proposal `cancelled_by`)."""
    row = {
        "id": uuid4(),
        "chat_id": uuid4(),
        "message_id": uuid4(),
        "state": "cancelled",
        "title": "t",
        "items": {**proposal_document(), "cancelled_by": "message"},
        "created_at": NOW,
        "expires_at": NOW + timedelta(minutes=60),
        "decided_at": NOW,
    }
    view = views.proposal(row, NOW)
    assert view["state"] == "cancelled" and view["cancelled_by"] == "message"
    assert view["can_undo"] is False
    row["items"] = {**proposal_document(), "cancelled_by": "newer_change"}
    assert views.proposal(row, NOW)["cancelled_by"] == "newer_change"
    # A card stored by the first REV-81 build reads as cancelled by a message.
    row["items"] = {**proposal_document(), "cancelled_by_message": True}
    view = views.proposal(row, NOW)
    assert view["cancelled_by"] == "message" and "cancelled_by_message" not in view
    row["items"] = proposal_document()
    assert "cancelled_by" not in views.proposal(row, NOW)  # the Cancel button


def test_prompt_says_a_new_message_cancels_the_waiting_change():
    """Requirements: REV-81; assistant 6 (the model prepares it again when asked)."""
    from keep.assistant.prompt import system_prompt

    def prompt_for(role):
        return system_prompt(
            actor={"display_name": "Dana", "id": str(uuid4())},
            role=role,
            tenant={"name": "Payments", "kind": "specific"},
            screen={},
        )

    text = prompt_for("edit")
    assert "Keep cancels the change that was waiting" in text
    assert '"cancelled when the user wrote again"' in text
    assert "prepare it again with the same values" in text
    assert "Keep cancels the change" not in prompt_for("view")


@pytest.mark.parametrize("role", ["view", "edit"])
def test_prompt_says_where_users_rename_and_delete_their_chats(role):
    """Requirements: REV-84; assistant 1, 2 and 5 (no tool does either, any role may).

    A chat has no page, so "the object's own page" sent people nowhere, and a viewer
    would hear that a change needs edit access.
    """
    from keep.assistant.prompt import system_prompt

    text = system_prompt(
        actor={"display_name": "Dana", "id": str(uuid4())},
        role=role,
        tenant={"name": "Payments", "kind": "specific"},
        screen={},
    )
    (rule,) = [line for line in text.split("\n") if line.startswith("- You can't delete")]
    assert "rename a chat" in rule
    assert 'for a chat, its ⋯ menu under "Your chats" in this panel' in rule
    assert ("their own chats needs no such access" in text) is (role == "view")


def test_prompt_says_which_field_is_keeps_status():
    """Requirements: REV-79; assistant 4 (read tools and filters).

    The feed profile lists both display_status and the v1 sender's acknowledged; a
    model that filtered on acknowledged would treat owned alerts as still open.
    """
    from keep.assistant.prompt import system_prompt

    text = system_prompt(
        actor={"display_name": "Dana", "id": str(uuid4())},
        role="edit",
        tenant={"name": "Global", "kind": "global"},
        screen={},
    )
    assert "status people see in Keep (Firing, Acknowledged, Resolved) is display_status" in text
    assert "Firing means firing with no owner" in text


def test_prompt_lists_every_filter_field_but_environment():
    """Requirements: REV-85; assistant 3 (the environment reaches the model in results).

    Listing environment changed every turn's system prompt, and a turn that looks nothing
    up lost answers in the assistant-learning harness; filters still accept the field.
    """
    from keep.assistant.prompt import cel_fields, system_prompt
    from keep.cel.routes import describe_profile

    text = system_prompt(
        actor={"display_name": "Dana", "id": str(uuid4())},
        role="edit",
        tenant={"name": "Payments", "kind": "specific"},
        screen={},
    )
    (line,) = [line for line in text.split("\n") if line.startswith("Alert filters are Keep CEL")]
    listed = {part.split(" (")[0] for part in cel_fields()[1].split("; ")}
    catalog = {item.name for item in describe_profile("feed").fields}
    assert "environment" in catalog
    assert listed == catalog - {"environment"}
    assert "environment" not in line and "site (string)" in line


def test_search_breaks_every_match_down_by_alert_name(monkeypatch):
    """Requirements: REV-79; assistant 3 (Q1: at most 20 rows to the model).

    A model that read 20 rows of 65 described all of them from those rows, and joined
    counts of different alerts when it had separate counts per field. When the rows leave
    matches out, the result breaks every match down by alert name, each name with the
    counts of its own alerts and owners by name.
    """
    from keep.search.counts import NameBreakdown, NameCount

    rows = [{"id": str(uuid4()), "name": "Synthetic probe", "severity": "warning"}] * 20
    owner = str(uuid4())
    replica = NameCount(
        "Replica lag",
        45,
        {
            "severity": {"critical": 45},
            "node_name": {"pay-db-1": 23, "pay-db-2": 20},
            "application": {"payments": 45},
            "assignee_id": {owner: 2},
        },
        {"node_name": 2, "assignee_id": 43},
        {"firing": 43, "acknowledged": 2},
        "2026-12-17T17:35:00+00:00",
        "2026-12-17T22:00:00+00:00",
    )
    breakdown = {
        "total": 65,
        "breakdown": NameBreakdown([replica], 20),
        "owners": {owner: "Omer Katz"},
    }
    asked = []
    # The Feed gives its total as text.
    monkeypatch.setattr(tools, "_feed", lambda *_: {"data": rows, "meta": {"total": "65"}})
    monkeypatch.setattr(tools, "_breakdown", lambda turn, args: asked.append(args.cel) or breakdown)

    result = tools.search_alerts(None, tools.SearchArgs(cel='display_status != "resolved"')).data

    assert (result["total"], len(result["alerts"]), result["not_listed"]) == ("65", 20, 45)
    assert result["all_matches"] == {
        "names": {
            "Replica lag": {
                "count": 45,
                "display_status": {"firing": 43, "acknowledged": 2},
                "severity": {"critical": 45},
                "node_name": {"pay-db-1": 23, "pay-db-2": 20},
                "application": {"payments": 45},
                "owner": {"Omer Katz": 2},
                "other_values": {"node_name": 2, "owner": 43},
                "oldest": "2026-12-17T17:35:00+00:00",
                "newest": "2026-12-17T22:00:00+00:00",
            }
        },
        "other_names": 20,
    }
    assert asked == ['display_status != "resolved"']

    # No breakdown, but the rows and not_listed, when its lists may be incomplete, when
    # the matches changed since the rows were read, or when the count fails.
    def failed(turn, args):
        raise unavailable("count_snapshot_changed")

    for change in ({"breakdown": None}, {"total": 66}):
        monkeypatch.setattr(tools, "_breakdown", lambda turn, args, c=change: breakdown | c)
        result = tools.search_alerts(None, tools.SearchArgs(cel="true")).data
        assert (len(result["alerts"]), result["not_listed"], "all_matches" in result) == (
            20,
            45,
            False,
        )
    monkeypatch.setattr(tools, "_breakdown", failed)
    result = tools.search_alerts(None, tools.SearchArgs(cel="true")).data
    assert (len(result["alerts"]), result["not_listed"], "all_matches" in result) == (20, 45, False)


def test_all_matches_count_environments_and_leave_them_out_for_v1(monkeypatch):
    """Requirements: REV-79, REV-85; assistant 3 (Q1 breakdown)."""
    from keep.search.counts import NameBreakdown, NameCount

    rows = [{"id": str(uuid4()), "name": "Disk full", "severity": "high"} for _ in range(20)]
    v2 = NameCount(
        "Disk full",
        30,
        {"severity": {"high": 30}, "environment": {"production": 18, "stage": 12}},
        {},
        {"firing": 30},
        None,
        None,
    )
    v1 = NameCount(
        "Disk full",
        30,
        {"severity": {"major": 30}, "environment": {}},
        {"environment": 30},
        {"firing": 30},
        None,
        None,
    )
    monkeypatch.setattr(tools, "_feed", lambda *_: {"data": rows, "meta": {"total": "30"}})
    for item, expected in ((v2, {"production": 18, "stage": 12}), (v1, None)):
        found = {"total": 30, "breakdown": NameBreakdown([item], 0), "owners": {}}
        monkeypatch.setattr(tools, "_breakdown", lambda turn, args, f=found: f)
        entry = tools.search_alerts(None, tools.SearchArgs()).data["all_matches"]["names"][
            "Disk full"
        ]
        assert entry.get("environment") == expected
        assert "other_values" not in entry


def test_alert_rows_carry_the_environment_of_v2_alerts():
    """Requirements: REV-85; assistant 3 (Q1, Q2, Q3)."""
    assert "environment" in tools.ALERT_KEYS
    assert tools._alert({"id": "a", "environment": "stage"})["environment"] == "stage"
    assert "environment" not in tools._alert({"id": "a", "environment": None})


def test_search_that_lists_every_match_adds_nothing(monkeypatch):
    """Requirements: REV-79; assistant 3 (Q1: at most 20 rows to the model)."""
    rows = [{"id": str(uuid4()), "name": "Replica lag", "severity": "critical"} for _ in range(20)]
    monkeypatch.setattr(tools, "_feed", lambda *_: {"data": rows, "meta": {"total": "20"}})
    monkeypatch.setattr(tools, "_breakdown", lambda *_: pytest.fail("no breakdown needed"))

    result = tools.search_alerts(None, tools.SearchArgs(cel='display_status == "firing"')).data

    assert set(result) == {"total", "alerts"}


def test_names_that_suggest_test_data_come_with_a_note(monkeypatch):
    """Requirements: REV-79; assistant 3 (Q1, Q2, Q3, Q7).

    Asked which alerts it could ignore, the model said alerts on a demo or staging node
    were test data, as a fact, though Keep records no such thing. A result whose names
    hold such a word says beside them that the names only suggest it; other results are
    unchanged.
    """
    rows = [
        {"id": str(uuid4()), "name": "Health check failed", "node_name": "staging-web-2"},
        {"id": str(uuid4()), "name": "Queue backlog", "application": "orders"},
    ]
    monkeypatch.setattr(tools, "_feed", lambda *_: {"data": rows, "meta": {"total": "2"}})
    result = tools.search_alerts(None, tools.SearchArgs()).data
    # Since REV-85 the note points to the environment field instead of saying that Keep
    # records nothing (user decision Q2 of 2026-12-19).
    note = result["names_note"]
    assert "Keep records where a v2 alert comes from only in its environment field" in note
    assert '"staging-web-2" don\'t change it and only suggest test, demo or noise data' in note
    assert "Keep doesn't record" not in note
    assert "Queue backlog" not in note

    # Whole words of where an alert comes from only: a "test" inside another word, and an
    # alert's own name or object, which say what went wrong, suggest nothing.
    plain = [
        {"id": str(uuid4()), "name": "Contest API errors", "node_name": "latest-db-1"},
        {"id": str(uuid4()), "name": "Ping test failed", "object": "/dev/sda1"},
    ]
    monkeypatch.setattr(tools, "_feed", lambda *_: {"data": plain, "meta": {"total": "2"}})
    assert "names_note" not in tools.search_alerts(None, tools.SearchArgs()).data

    # A name that only the breakdown of all matches holds counts too.
    spread = {"names": {"Disk full": {"count": 30, "node_name": {"demo-node-07": 30}}}}
    data = tools.with_names_note({}, plain, spread)
    assert '"demo-node-07"' in data["names_note"]

    detail = tools.alert_detail({"id": "a", "application": "qa-reports"}, [], [], [])
    assert '"qa-reports"' in detail["names_note"]
    assert "names_note" not in tools.alert_detail({"id": "a", "name": "Disk full"}, [], [], [])

    # An incident's linked alerts too.
    incident = {"id": str(uuid4()), "title": "Checkout down"}
    monkeypatch.setattr("keep.incidents.routes.detail", lambda *_: {"data": incident})
    monkeypatch.setattr("keep.incidents.history.linked_alerts", lambda *_, **__: {"data": rows})
    monkeypatch.setattr(tools, "_incident_collection", lambda *_: [])
    reader = SimpleNamespace(tenant_id=str(uuid4()), request=None, actor_id=str(uuid4()))
    args = tools.IncidentArgs(incident_id=incident["id"])
    assert '"staging-web-2"' in tools.get_incident(reader, args).data["names_note"]


def test_the_names_note_gives_way_before_the_data(monkeypatch):
    """Requirements: REV-79; assistant 3 (Q1) and 4 (bounded tool results). A result that
    fits only without the note keeps its data."""
    data = tools.with_names_note(
        {"alerts": [{"note": "x" * (tools.MAX_RESULT_BYTES - 200)}]},
        [{"node_name": "staging-web-2"}],
    )
    assert "names_note" in data
    shown = json.loads(tools.result_text("search_alerts", data))["data"]
    assert shown["alerts"] == data["alerts"] and "names_note" not in shown
