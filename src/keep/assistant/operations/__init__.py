"""Change operations the assistant can propose (REV-79, assistant 3, 6 and 7).

A proposal is a stored preview. keep-api builds it from the model's typed arguments
and the current state; the model never writes field rows, command identities or
revisions. Each item runs, once approved, as the existing Keep command (the route
handler itself), so authorization, validation, revisions, receipts, history and live
publishing are that command's own.

How to add an operation
-----------------------
1. Put it in a module of this package, one module per area (``alerts.py`` holds the
   eight alert operations; add ``incidents.py``, ``configuration.py`` and so on).
2. Subclass ``Operation`` and set the class attributes:

   - ``kind``: the spec's kind, such as ``"incident.resolve"``.
   - ``icon``: one of ``ICONS`` (spec section 5).
   - ``target_type``: ``alert``, ``incident``, ``preset``, ``dashboard``, ``rule`` or
     ``maintenance``; ``noun`` (singular, plural) names targets in footnotes.
   - ``tool``: the propose tool's name (``"propose_incident_resolve"``), or None when
     the kind is reached only as another operation's inverse.
   - ``description``: what the tool does, for the model. Plain words.
   - ``Args``: a pydantic model (``ToolArgs``) of the tool's arguments; reuse the
     command's request model fields and limits. IDs are canonical UUID strings.
   - ``editable``: ``"text"`` or ``"severity"`` when the user may change that value
     on the card before approving (override ``edit``).

3. Implement:

   - ``targets(args)``: one JSON-safe dict per item, the per-target arguments
     (at most ``MAX_ITEMS`` in all). Prepare again and Undo rebuild items from these.
   - ``title(conn, ctx, args, count)``: the card title, such as "Resolve 3 alerts".
   - ``preview(conn, ctx, target)``: read the current state in ``conn`` (already
     authorized for ``ctx.tenant_id``) and return a ``Draft``, or None when the item
     would change nothing (it is left out and counted in the footnote). Raise
     ``AppError`` to leave the target out with that message as the reason. The old
     values in ``Draft.fields`` must be the ones ``Draft.expected_revision`` guards:
     read them from the same row as the revision.
   - ``execute(request, ctx, item)``: call the existing handler with a request model
     built from ``item["payload"]``, ``item["command_id"]`` and
     ``item["expected_revision"]``. Let ``AppError`` propagate; the framework turns
     4xx errors into a ``not_applied`` result and lets 5xx end the approval request
     (the proposal stays ``approving`` and a retry continues). A handler that cannot
     be called directly gets its body moved into a module function with no behavior
     change, the route calling that function.
   - ``conflict(conn, ctx, item)``: after a ``revision_conflict``, return
     ``(reason, now_rows)``: who changed the target and when, and its current values.
   - ``inverse(item)``: ``{"kind", "args"}`` that undoes an applied item, using
     ``item["before"]`` (the old values the preview stored), or None (spec section 7).
   - ``left(item)``: the values an applied item left, under the names its inverse's
     ``before`` uses. Undo runs without a preview, so an item whose values are no
     longer these was changed since and is not undone. The default is the payload;
     override it when the payload names or formats them differently.
   - ``contents(items)``: what the card changes, in words, for the model. The default
     names a new object and counts the items otherwise ("4 alerts"); override it when
     one item holds several things, such as a new dashboard's panels.
   - Optionally ``offered(request)`` (False hides the tool, for example while a
     feature is turned off), ``summary(args, ctx)``, ``actions(args)`` and
     ``edit(item, edit)``.

4. Register it with the ``@register`` decorator and add the module to ``MODULES``
   below. The propose tool is offered to edit and admin users only.
5. Test it: a unit test of its preview rows, and a delivery integration test
   (``tests/integration/test_assistant_*.py``) that proposes it with the scripted
   model, checks the preview's old values against the stored state, approves it and
   checks the change and the ``via`` marker in history (A9). Add the tool name to the
   allow-list in keep-api ``tests/unit/test_assistant_core.py`` (A13).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
import re
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, ValidationError

from keep.serialization import wire
from keep.shared.errors import AppError

MAX_ITEMS = 100
ICONS = frozenset(
    {
        "assign",
        "resolve",
        "reopen",
        "dismiss",
        "note",
        "incident",
        "link",
        "ticket",
        "maintenance",
        "preset",
        "dashboard",
        "rule",
        "power",
        "undo",
    }
)
# Kept in the stored proposal but never returned.
INTERNAL = (
    "command_id",
    "expected_revision",
    "payload",
    "before",
    "planned",
    "changed_since",
)
PUBLIC_ITEM = ("index", "kind", "target", "fields", "unchanged_fields", "editable", "result")
MODULES = (
    "keep.assistant.operations.alerts",
    "keep.assistant.operations.incidents",
    "keep.assistant.operations.configuration",
)
OPERATIONS: dict[str, "Operation"] = {}


class ToolArgs(BaseModel):
    """Tool arguments: JSON from the model, unknown fields refused."""

    model_config = ConfigDict(extra="forbid")


def uuid_text(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("Canonical lowercase UUID required")
    return value


class ProposalRefused(Exception):
    """The tool call cannot become a proposal; the text goes back to the model."""


@dataclass
class Context:
    """Who acts, where, and with which role, at preview or approval time."""

    request: object
    tenant_id: str
    actor: dict
    role: str
    tenant: dict
    # What the user did to run the change, for conflict reasons ("before you approved").
    decision: str = "approved"

    @property
    def actor_id(self):
        return str(self.actor["id"])

    def is_you(self, principal_id):
        return principal_id is not None and str(principal_id) == self.actor_id


@dataclass
class Draft:
    target: dict
    fields: list
    expected_revision: str | None
    payload: dict
    before: dict = field(default_factory=dict)
    unchanged_fields: list | None = None
    editable: str | None = None


class Operation:
    kind = ""
    icon = ""
    target_type = ""
    noun = ("item", "items")
    tool: str | None = None
    description = ""
    Args: type[ToolArgs] | None = None
    editable: str | None = None

    def targets(self, args) -> list[dict]:
        raise NotImplementedError

    def title(self, conn, ctx, args, count) -> str:
        raise NotImplementedError

    def offered(self, request) -> bool:
        return True

    def preview(self, conn, ctx, target) -> Draft | None:
        raise NotImplementedError

    def execute(self, request, ctx, item) -> None:
        raise NotImplementedError

    def conflict(self, conn, ctx, item):
        return "It changed after the preview was prepared.", []

    def inverse(self, item):
        return None

    def left(self, item) -> dict:
        return item["payload"]

    def summary(self, args, ctx):
        return None

    def actions(self, args):
        return None

    def edit(self, item, edit):
        raise AppError("invalid_edit", "This item can't be edited before approval.", 422)

    def contents(self, items) -> str:
        target = items[0]["target"]
        if "id" not in target:  # new: the card's heading may not name it
            return f"1 {self.noun[0]} “{target['title']}”"
        return f"{len(items)} {self.words(len(items))}"

    def unchanged_note(self, count):
        return f"{count} {self.words(count)} that would not change {_was(count)} left out."

    def words(self, count):
        return self.noun[0] if count == 1 else self.noun[1]


def _was(count):
    return "was" if count == 1 else "were"


def register(cls):
    operation = cls()
    assert operation.kind and operation.icon in ICONS, operation.kind
    assert operation.kind not in OPERATIONS, operation.kind
    OPERATIONS[operation.kind] = operation
    return cls


def load():
    for name in MODULES:
        import_module(name)
    return OPERATIONS


def proposable(request=None):
    """Operations offered as propose tools, by tool name."""
    return {
        op.tool: op
        for op in load().values()
        if op.tool and (request is None or op.offered(request))
    }


def validated(operation, arguments):
    try:
        return operation.Args.model_validate(arguments)
    except ValidationError as error:
        paths = sorted({".".join(map(str, item["loc"])) or "arguments" for item in error.errors()})
        raise ProposalRefused("Invalid arguments: " + ", ".join(paths)) from None


def plan_of(operation, args):
    targets = operation.targets(args)
    if not targets:
        raise ProposalRefused("Name at least one target.")
    if len(targets) > MAX_ITEMS:
        raise ProposalRefused(f"A proposal holds at most {MAX_ITEMS} items; split the request.")
    return [{"kind": operation.kind, "args": target} for target in targets]


def build(conn, ctx, plan, *, title, icon, summary=None, actions=None, undo_of=None):
    """Preview every planned item against current state; the stored proposal document.

    Items that would change nothing are left out and counted in the footnote, as are
    targets whose preview failed (with the reason). Raises ProposalRefused when no
    item remains.
    """
    load()
    items, unchanged, refused = [], {}, {}
    for position, entry in enumerate(plan[:MAX_ITEMS]):
        operation = OPERATIONS[entry["kind"]]
        try:
            draft = operation.preview(conn, ctx, entry["args"])
        except AppError as error:
            if error.status >= 500:
                raise
            key = (operation.kind, error.message)
            refused[key] = refused.get(key, 0) + 1
            continue
        if draft is None:
            unchanged[operation.kind] = unchanged.get(operation.kind, 0) + 1
            continue
        item = {
            "index": len(items),
            "kind": operation.kind,
            "target": draft.target,
            "fields": draft.fields,
            "command_id": str(uuid4()),
            "expected_revision": draft.expected_revision,
            "payload": draft.payload,
            "before": draft.before,
            "planned": position,
        }
        if draft.unchanged_fields:
            item["unchanged_fields"] = draft.unchanged_fields
        if draft.editable:
            item["editable"] = draft.editable
        items.append(item)
    notes = [OPERATIONS[kind].unchanged_note(count) for kind, count in unchanged.items()]
    notes += [
        f"{count} {OPERATIONS[kind].words(count)} {_was(count)} left out: {reason}"
        for (kind, reason), count in refused.items()
    ]
    if not items:
        raise ProposalRefused(" ".join(notes) or "Nothing would change.")
    document = {
        "icon": icon,
        "title": title,
        "summary": summary,
        "items": items,
        "footnote": " ".join(notes) or None,
        "actions": actions,
        "undo_of": undo_of,
        "plan": plan,
    }
    return document


def propose(conn, ctx, operation, arguments):
    """A proposal document from one propose tool call."""
    args = validated(operation, arguments)
    plan = plan_of(operation, args)
    document = build(
        conn,
        ctx,
        plan,
        title=operation.title(conn, ctx, args, len(plan)),
        icon=operation.icon,
        summary=operation.summary(args, ctx),
        actions=operation.actions(args),
    )
    # Prepare again re-runs the same call against the state at that time.
    document["operation"] = operation.kind
    document["arguments"] = args.model_dump(mode="json")
    return document


def rebuild(conn, ctx, document):
    """Prepare again: the same operations against current state (assistant 6)."""
    load()
    operation = OPERATIONS.get(document.get("operation") or "")
    if operation is not None and document.get("arguments") is not None:
        return propose(conn, ctx, operation, document["arguments"])
    return build(
        conn,
        ctx,
        document["plan"],
        title=document["title"],
        icon=document["icon"],
        summary=document.get("summary"),
        actions=document.get("actions"),
        undo_of=document.get("undo_of"),
    )


def undo_of(conn, ctx, proposal_id, title, document):
    """The inverse proposal of an applied or partial one (assistant 7).

    It runs without a separate approval (``direct``), so nobody previews what it would
    replace: an item whose target no longer holds the values the change left is marked
    ``changed_since`` and reports a conflict instead of running.
    """
    load()
    undone = [(item, inverse) for item in document["items"] if (inverse := inverse_of(item))]
    if not undone:
        raise ProposalRefused("Nothing in this change can be undone.")
    result = build(
        conn,
        ctx,
        [inverse for _, inverse in undone],
        title=f"Undo: {title}",
        icon="undo",
        undo_of=str(proposal_id),
    )
    result["direct"] = True
    for item in result["items"]:
        if changed_since(undone[item["planned"]][0], item):
            item["changed_since"] = True
    return result


def changed_since(applied, inverse):
    """Whether the values ``inverse`` would replace are not the ones ``applied`` left."""
    left, found = wire(OPERATIONS[applied["kind"]].left(applied)), wire(inverse["before"])
    return any(left[key] != found[key] for key in left.keys() & found.keys())


def public_item(item):
    return {key: item[key] for key in PUBLIC_ITEM if item.get(key) is not None}


def can_undo(state, document):
    if state not in ("applied", "partial"):
        return False
    return any(inverse_of(item) is not None for item in document["items"])


def inverse_of(item):
    if (item.get("result") or {}).get("outcome") != "applied":
        return None
    operation = load().get(item["kind"])
    return operation.inverse(item) if operation else None


def apply_edits(document, edits):
    """Approval edits: note text or incident severity, before any item runs."""
    load()
    by_index = {item["index"]: item for item in document["items"]}
    for edit in edits or ():
        item = by_index.get(edit.index)
        if item is None or not item.get("editable"):
            raise AppError("invalid_edit", "This item can't be edited before approval.", 422)
        OPERATIONS[item["kind"]].edit(item, edit)


# Readable reasons for errors an item can meet at approval time.
REASONS = {
    "forbidden": "You no longer have edit access in this tenant.",
    "not_found": "It no longer exists or you can no longer see it.",
    "ineligible_assignee": "That person can't be assigned here any more.",
    "dismissal_disabled": "Dismissing alerts is turned off in this Keep.",
    "alert_not_firing": "Only a firing alert can be dismissed.",
    "dismissal_end_passed": "The dismissal's end has already passed.",
    "dismissal_too_long": "A dismissal can last up to 30 days.",
}


def reason_for(error):
    return REASONS.get(error.code) or error.message


# Field row helpers (spec section 5, FieldRow) -------------------------------------


def row(label, kind, *, old=..., new=..., **extra):
    result = {"label": label, "kind": kind}
    if old is not ...:
        result["old"] = old
    if new is not ...:
        result["new"] = new
    result.update({key: value for key, value in extra.items() if value is not None})
    return result


def unchanged_row(label, kind, value):
    return {"label": label, "kind": kind, "new": value, "unchanged": True}


def person(conn, ctx, principal_id):
    if principal_id is None:
        return None
    found = conn.execute(
        "SELECT id,display_name FROM principals WHERE id=%s", (principal_id,)
    ).fetchone()
    name = found["display_name"] if found else "Unknown person"
    return {"id": str(principal_id), "name": name, "is_you": ctx.is_you(principal_id)}


def word_diff(old, new):
    """Word-by-word diff rows: [{op: same | del | ins, text}]."""
    from difflib import SequenceMatcher

    before, after = re.findall(r"\S+|\s+", old or ""), re.findall(r"\S+|\s+", new or "")
    result = []

    def add(op, parts):
        text = "".join(parts)
        if not text:
            return
        if result and result[-1]["op"] == op:
            result[-1]["text"] += text
        else:
            result.append({"op": op, "text": text})

    for tag, i1, i2, j1, j2 in SequenceMatcher(a=before, b=after, autojunk=False).get_opcodes():
        if tag == "equal":
            add("same", before[i1:i2])
        else:
            add("del", before[i1:i2])
            add("ins", after[j1:j2])
    return result


def ago(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} second{'s' if seconds != 1 else ''}"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours = minutes // 60
    return f"{hours} hour{'s' if hours != 1 else ''}"


def utc_text(value):
    """A short display time; alerts have no timezone of their own, so UTC."""
    return value.strftime("%Y-%m-%d %H:%M UTC") if value is not None else None
