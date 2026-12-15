"""Requirements: REV-82; assistant 14 and 15.

The review service without a database: the name check of the problems list, what the
model is given of a chat, which of its answers can be used, and what the logs hold.
Claiming, counting, learning and outages run on PostgreSQL in keep-delivery
(``test_assistant_learning.py``).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from keep.assistant import habits, names, problems, review
from keep.observability.metrics import REGISTRY
from keep.observability.testing import capture_records
from keep.assistant.providers import ModelUnavailable, Reply, ToolCall

NOW = datetime(2026, 12, 15, 9, 0, tzinfo=UTC)


def user(seq, text, **more):
    body = {"text": text, "context_label": None, "screen": None, "turn": {"state": "done"}}
    return {
        "id": uuid4(),
        "seq": seq,
        "role": "user",
        "created_at": NOW + timedelta(minutes=seq),
        "body": body | more,
    }


def reply(seq, text="", **more):
    blocks = [{"kind": "paragraph", "segments": [{"text": text}]}] if text else []
    body = {"steps": [], "blocks": blocks, "refs": {}, "model_text": text}
    return {
        "id": uuid4(),
        "seq": seq,
        "role": "assistant",
        "created_at": NOW + timedelta(minutes=seq),
        "body": body | more,
    }


def card(message, **more):
    """A stored proposal of ``message``: one alert assigned to a person."""
    fields = [
        {
            "label": "Owner",
            "kind": "person",
            "old": None,
            "new": {"id": str(uuid4()), "name": "Dana Levi", "is_you": False},
        }
    ]
    target = {"type": "alert", "id": str(uuid4()), "title": "Card authorisation latency above 2s"}
    return {
        "message_id": message["id"],
        "title": "Assign 1 alert to Dana Levi",
        "state": "cancelled",
        "expires_at": NOW + timedelta(hours=1),
        "items": {"items": [{"kind": "assign", "target": target, "fields": fields}]},
    } | more


def chat():
    """A chat that gives names away in each of the places a chat can."""
    asked = user(
        0,
        "is checkout-api down? PaymentGateway looked wrong since the release of this morning",
        context_label="Incident: Slow checkout",
        turn={
            "state": "done",
            "tools": [
                {
                    "tool": "search_alerts",
                    "arguments": {"cel": "application == 'Ledger' && severity == 'critical'"},
                    "results": 14,
                },
                {"tool": "search_incidents", "arguments": {"text": "Aurora"}, "results": 1},
            ],
        },
    )
    answered = reply(
        1,
        "The node db17.payments.internal is at 10.20.30.40.",
        steps=[
            {
                "label": "Searched alerts",
                "detail": "node == 'Zeus'",
                "detail_kind": "cel",
                "state": "done",
            },
            {
                "label": "Used what I know",
                "detail": "“prod” means Ganymede and Callisto; “mine” means Europa",
                "detail_kind": "memory",
                "state": "done",
            },
        ],
    )
    answered["body"]["blocks"].append(
        {
            "kind": "results",
            "type": "alert",
            "items": [{"id": str(uuid4()), "title": "Disk almost full on orders_db"}],
        }
    )
    return [asked, answered], [card(answered)]


def chat_names():
    messages, proposals = chat()
    return names.of_chat(messages, proposals, tenants=["Nimbus"], people=["Omer Katz", "yossi"])


# The name check (A5) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "leak",
    [
        "checkout-api",  # typed only by the user
        "Checkout API",  # written differently
        "payment gateway",  # inner capitals
        "Omer",  # one word of a person's name
        "katz",
        "Yossi",
        "Dana",  # on a card
        "Nimbus",  # the tenant
        "Slow checkout",  # the screen
        "Ledger",  # a filter of a tool call
        "Aurora",  # a search text
        "Zeus",  # a filter of a step
        "Prod",  # a word the user taught
        "Callisto",
        "Europa",
        "orders_db",  # inside an alert's title
        "Disk almost full on orders_db",
        "card authorisation latency above 2s",
        "db17",
        "db17.payments.internal",
        "10.20.30.40",
        "looked wrong since the release of",  # six of the user's words
        # Never in an entry, whatever the chat holds.
        "192.168.1.9",
        "fe80::1:2:3:4",
        "https://wiki/page",
        "ops@example.com",
        "host7.example.org",
        "7d0c1f1e-58a4-4c8e-9b0d-0f3a5a3b1c2d",
        "deadbeef0042",
        "1234567",
        "054-123-4567",
        "/var/log/kraken",
    ],
)
def test_an_entry_never_gives_a_name_away(leak):
    """Requirements: REV-82; assistant 15; plan A5."""
    found = chat_names().found(f"Asked about {leak}, it answered something else.")
    assert found, leak


def test_a_part_of_a_title_gives_it_away_too():
    """Requirements: REV-82; assistant 15."""
    given = names.ChatNames(
        names=["Payment timeouts in Haifa"], texts=["Assigned to Amir Tal."], users=["Is Acme up?"]
    )
    said = "Asked about payment timeouts in Haifa for Acme, it named Amir."
    assert given.found(said) == [
        "payment timeouts in Haifa",
        "payment timeouts",
        "Haifa",
        "Acme",
        "Amir",
    ]
    assert given.found("Asked about a payment in two places, it named one person.") == []


def test_a_prefix_of_another_script_does_not_hide_a_name():
    """Requirements: REV-82; assistant 15."""
    given = names.ChatNames(users=["מה קורה ב-checkout-api עכשיו"])
    assert given.found("It looked at checkout-api only.") == ["checkout-api"]


@pytest.mark.parametrize(
    "leak",
    [
        "web-server-01",
        "login-api",
        "Login API",
        "NODE-7",
        "host-12",
        "test-server-2",
        "user-service",
        "message_queue",
        "Order Service",  # the value of a filter
        "storage",
        "search",
        "High error count",  # the title of a result
    ],
)
def test_a_name_made_of_ordinary_words_is_refused(leak):
    """Requirements: REV-82; assistant 15; plan A5."""
    asked = user(
        0,
        "is web-server-01 down? and login-api, node-7, host-12, test-server-2, user-service, "
        "message_queue?",
        turn={
            "state": "done",
            "tools": [
                {
                    "tool": "search_alerts",
                    "arguments": {
                        "cel": "application == 'Order Service' || object.contains('storage') "
                        "|| node_name in ['search', 'kraken']"
                    },
                }
            ],
        },
    )
    answered = reply(1, "Here it is.")
    shown = [{"id": str(uuid4()), "title": "High error count"}]
    answered["body"]["blocks"].append({"kind": "results", "type": "alert", "items": shown})
    given = names.of_chat([asked, answered], [], tenants=["Global"], people=["Alex Morag"])
    assert given.found(f"Asked whether {leak} was down, it said yes.") == [leak]


def test_ordinary_compounds_and_filter_values_are_not_names():
    """Requirements: REV-82; assistant 15. The chat holds each of them."""
    said = (
        "A read-only, long-running, server-side and per-host count of the top-10 for the "
        "last-7-days in UTC+2, with a follow-up on my services and all the nodes, by "
        "last_received_at and node_name, for critical firing alerts in Global."
    )
    asked = user(
        0,
        said.lower(),
        turn={
            "state": "done",
            "tools": [
                {
                    "tool": "search_alerts",
                    "arguments": {
                        "cel": "severity == 'critical' && status in ['firing'] "
                        "&& operator == 'Global' && message.contains('error')"
                    },
                }
            ],
        },
    )
    given = names.of_chat([asked], [], tenants=["Global"], people=["Alex Morag"])
    given.runs = set()  # six words in a row have their own test
    assert given.found(said + " It also counted an error.") == []


def test_a_name_the_chat_spells_in_another_script_is_refused():
    """Requirements: REV-82; assistant 15. The chat is in Hebrew, the entry in English."""
    given = names.ChatNames(users=["תעביר את זה לדנה לוי בחיפה"])
    said = "Asked to assign it to Dana Levi in Haifa, it answered in English for Alex in Keep."
    assert given.found(said) == ["Dana", "Levi", "Haifa"]


# The entries of the approved mock: wrong, needs fixing, example.
MOCK = [
    (
        "Asked for unowned alerts, it also counted resolved ones.",
        "“Unowned” should mean firing alerts with no owner.",
        "Asked how many alerts have no owner. It searched by owner only, with no status filter, "
        "and answered 14 instead of 9.",
    ),
    (
        "It proposed a change to one alert when the request was about every alert on the screen.",
        "With nothing selected, “these” should mean the whole list.",
        "Asked to assign “these” to Alex with 6 alerts on the screen and none selected. The card "
        "had only the first alert.",
    ),
    (
        "It said an incident had no notes when it had several.",
        "It should read an incident’s notes before saying there are none.",
        "Asked what was written on incident “Slow checkout”. It opened the incident, didn’t open "
        "its notes, and said there were none.",
    ),
    (
        "Asked about last night, it answered with the last 24 hours.",
        "“Last night” should mean the evening and night before, in the user’s time zone.",
        "Asked at 09:00 what fired last night. It searched from 09:00 the day before, so the list "
        "had alerts from the afternoon.",
    ),
    (
        "Asked to compare two weeks, it gave the count for only one of them.",
        "It has no way to count alerts for two periods in one answer.",
        "Asked if this week had more critical alerts than last week. It counted this week only "
        "and didn’t say last week was missing.",
    ),
    (
        "It asked who should own an alert after the user had already named the person.",
        "It should use a name given earlier in the same chat.",
        "Was told that Alex handles the database alerts, then asked to assign one. It asked who "
        "the owner should be.",
    ),
    (
        "It proposed a maintenance window in UTC when the user gave a local time.",
        "A time with no zone should be read in the user’s time zone.",
        "Asked for a window from 22:00 to 02:00. The card showed 22:00 to 02:00 UTC for a user "
        "two hours ahead of UTC.",
    ),
    (
        "It repeated the whole alert list after every follow-up question.",
        "A follow-up should get only what changed or what was asked.",
        "Asked which of the listed alerts was oldest. It listed all 12 again before answering.",
    ),
    (
        "It offered a preset that was deleted.",
        "It should check that a preset still exists before offering it.",
        "Asked for the database preset. It linked to one deleted the day before.",
    ),
    (
        "It didn’t restart a service when asked.",
        "It has no way to act on services outside Keep.",
        "Asked to restart a service. It answered that it can’t.",
    ),
]


@pytest.mark.parametrize("entry", MOCK, ids=range(1, 11))
def test_the_entries_of_the_mock_are_accepted(entry):
    """Requirements: REV-82; assistant 15; plan A5. The chats hold the same figures and
    times, made-up people's names and the product's ordinary words."""
    asked = user(
        0,
        "Give me the 14 unowned ones since 09:00, not 9 of 12, and the follow-up for 22:00 to "
        "02:00 UTC+2 in the last 24h please",
        turn={
            "state": "done",
            "tools": [
                {
                    "tool": "search_alerts",
                    "arguments": {"cel": "severity == 'critical' && status == 'firing'"},
                }
            ],
        },
    )
    answered = reply(1, "There are 14 alerts, 6 of them critical, since 2026-12-14T09:00:00Z.")
    given = names.of_chat([asked, answered], [], tenants=["Global"], people=["Alex Morag"])
    texts = dict(zip(problems.LIMITS, entry, strict=True))
    assert (
        problems.refused(problems.Problem([asked], type="wrong_answer", texts=texts), given) == []
    )


# What the model is given and may answer ------------------------------------------------------


def test_the_chat_is_given_with_tools_cards_and_what_is_new():
    """Requirements: REV-82; assistant 14."""
    messages, proposals = chat()
    messages += [user(2, "no, all of them"), reply(3, "Here they are.")]
    text, labels = problems.transcript(messages, proposals, 2, NOW)
    assert "[M1 context, 2026-12-15 09:00 UTC, screen: Incident: Slow checkout]" in text
    assert "[M2 new, 2026-12-15 09:02 UTC]\nUser: no, all of them" in text
    assert "Tool: search_alerts" in text and "-> 14 results" in text
    assert "Change card: Assign 1 alert to Dana Levi (cancelled)" in text
    assert "Results shown: Disk almost full on orders_db" in text
    assert labels == {"M1": messages[0], "M2": messages[2]}


def found(**more):
    entry = {"messages": ["M2"], "type": "wrong_answer"}
    return entry | {"wrong": "a", "needs_fixing": "b", "example": "c"} | more


def test_only_new_messages_and_listed_numbers_count():
    """Requirements: REV-82; assistant 14; plan A3."""
    labels = {"M1": user(0, "before"), "M2": user(2, "new")}

    def accepted(*entries):
        read = problems.entries({"problems": list(entries)}, "problems", problems.Found)
        return problems.accepted(read, labels, 2, {7})

    (new,) = accepted(found(messages=["M1", "M2", "M2", "M9"]))
    assert new.messages == [labels["M2"]] and new.texts["wrong"] == "a"
    assert accepted(found(messages=["M1"])) == []  # reviewed before: context only
    assert accepted(found(known=8)) == []  # no such number
    assert accepted(found(wrong=" ")) == [] and accepted(found(type="other")) == []
    (known,) = accepted({"messages": ["M2"], "known": 7}, {"messages": ["M2"], "known": 7})
    assert known.number == 7
    assert len(accepted(*[found() for _ in range(5)])) == problems.MAX_PROBLEMS
    # An answer without the list isn't "no problems".
    assert problems.entries({}, "problems", problems.Found) is None


def test_a_long_text_keeps_its_whole_sentences():
    """Requirements: REV-82; assistant 15."""
    entry = found(messages=["M2"], wrong="It did. " * 30, needs_fixing="word " * 60)
    read = problems.entries({"problems": [entry]}, "problems", problems.Found)
    (problem,) = problems.accepted(read, {"M2": user(2, "new")}, 2, set())
    assert problem.texts["wrong"] == ("It did. " * 20).strip()
    assert problem.texts["needs_fixing"] == ("word " * 31).strip() + "…"


def spoken(chat_id, seq, text):
    return {"chat_id": chat_id, "seq": seq, "created_at": NOW, "text": text}


def test_a_habit_needs_two_chats_and_the_users_own_words():
    """Requirements: REV-82; assistant 14; plan A9."""
    one, two = uuid4(), uuid4()
    text, labels = habits.question(
        [
            spoken(one, 0, "show prod alerts, prod is payments-eu"),
            spoken(one, 2, "prod only"),
            spoken(two, 0, "PROD incidents"),
            spoken(two, 2, "and the others"),
        ]
    )
    assert "Chat C2\n[C2M1, 2026-12-15 09:00 UTC] PROD incidents" in text

    def learned(*messages, **fact):
        fact = fact or {"what": "word", "word": "prod", "names": ["payments-eu"]}
        read = habits.read({"habits": [{"messages": list(messages), **fact}]})
        return [chats for _, chats in habits.accepted(read, labels)]

    assert learned("C1M1", "C2M1") == [{str(one), str(two)}]
    assert learned("C1M1", "C1M2") == []  # one chat
    assert learned("C1M1", "C2M2") == []  # the second message doesn't hold the word
    assert learned("C1M1", "C7M1") == []  # no such message
    # A name the user never typed came from somewhere else.
    assert learned("C1M1", "C2M1", what="word", word="prod", names=["ledger-db"]) == []
    assert learned("C1M1", "C2M2", what="period", hours=12) == [{str(one), str(two)}]


# The model calls -------------------------------------------------------------------------------


class Model:
    """A model client that answers from a script."""

    provider = "openai"

    def __init__(self, *script):
        self.script, self.calls = list(script), []

    async def complete(self, system, messages, tools, *, timeout):
        self.calls.append(SimpleNamespace(system=system, text=messages[0]["text"], tools=tools))
        answer = self.script.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return Reply("", (ToolCall("1", tools[0]["name"], answer),))


def service(*script):
    """The service over a scripted model; its transactions are kept, not run."""
    result = review.Service(None, Model(*script), None)
    result.units = []

    async def unit(run, *args):
        result.units.append((run.__name__, args))

    result.unit = unit
    return result


def reviewed(listed=()):
    messages, proposals = chat()
    return review.Review(
        "claim",
        {"id": uuid4()},
        first_new=0,
        rows=messages,
        proposals=proposals,
        names=chat_names(),
        listed=list(listed),
        read_at=NOW,
    )


LEAK = found(messages=["M1"], example="Asked if checkout-api was down. It said yes.")
CLEAN = {
    "entry": 1,
    "wrong": "a",
    "needs_fixing": "b",
    "example": "Asked if an application was down.",
}


def test_a_leaking_entry_is_rewritten_once_and_then_dropped():
    """Requirements: REV-82; assistant 15; plan A5."""
    kept = service({"problems": [LEAK]}, {"entries": [CLEAN]})
    (problem,), refused = asyncio.run(kept.find_problems(reviewed()))
    assert problem.texts["example"] == CLEAN["example"] and refused == 0
    assert "checkout-api" in kept.client.calls[1].text.split("May not be in it:")[1]

    for again in (CLEAN | {"example": "Asked if Checkout API was down."}, {"entry": 5}):
        dropped = service({"problems": [LEAK]}, {"entries": [again]})
        assert asyncio.run(dropped.find_problems(reviewed())) == ([], 1)
        assert len(dropped.client.calls) == 2


def listed(count):
    """A long list, its first 150 open; the last two are fixed and dismissed."""
    states = ["open"] * (count - 2) + ["fixed", "dismissed"]
    return [
        {"number": n, "type": "wrong_change", "state": state, "wrong": "w", "needs_fixing": "n"}
        for n, state in enumerate(states, 1)
    ]


def test_a_new_entry_is_compared_with_the_whole_list():
    """Requirements: REV-82; assistant 14; plan A4."""
    run = service(
        {"problems": [found(messages=["M1"])]}, {"matches": [{"entry": 1, "number": 320}]}
    )
    (problem,), _ = asyncio.run(run.find_problems(reviewed(listed(320))))
    assert problem.number == 320
    first, second = run.client.calls
    assert "#150 " in first.text and "#151 " not in first.text
    # The fixed and the dismissed one come before the open ones that are left.
    assert second.text.index("#319 (fixed") < second.text.index("#320 (dismissed")
    assert second.text.index("#320 ") < second.text.index("#151 ")


def test_an_unusable_answer_is_told_from_an_outage():
    """Requirements: REV-82; assistant 14; plan A14."""
    for answer, code in (
        ({"nothing": 1}, review.MALFORMED),
        (ModelUnavailable("malformed_reply"), review.MALFORMED),
        (ModelUnavailable("connection"), review.UNAVAILABLE),
    ):
        run = service(answer)
        with pytest.raises(review.ReviewFailed) as failure:
            asyncio.run(run.find_problems(reviewed()))
        assert failure.value.code == code
        assert run.units == [("answered", (False,))]


# What leaves the service (A13) --------------------------------------------------------------------


def test_events_hold_numbers_and_never_text(strict_log_events):
    """Requirements: REV-82; assistant 14; observability 5; plan A13."""

    def count(outcome, reason):
        labels = {"event": "assistant_problem", "outcome": outcome, "reason": reason}
        return REGISTRY.get_sample_value("keep_events_total", labels) or 0

    stored = [(12, "new", "wrong_answer"), (7, "came_back", "wrong_change")]
    before = [count(*problem[1:]) for problem in stored]
    records = capture_records("api", "assistant-review")
    secret = "Asked about the ledger"
    run = service(
        {"problems": [found(messages=["M1"], wrong=secret)]},
        {"entries": [{"entry": 1, "wrong": secret, "needs_fixing": "b", "example": "c"}]},
    )

    async def unit(work, *args):
        return (stored, [("learned", "words")]) if work is review.save else None

    run.unit = unit
    claimed = reviewed()
    claimed.names = names.ChatNames()
    assert asyncio.run(run.run_one(claimed)) == 0

    written = records()
    assert [record["event"]["action"] for record in written] == [
        "assistant_problem",
        "assistant_problem",
        "assistant_memory",
        "assistant_review",
    ]
    assert [count(*problem[1:]) for problem in stored] == [n + 1 for n in before]
    said = json.dumps(written)
    assert secret not in said and "checkout-api" not in said
