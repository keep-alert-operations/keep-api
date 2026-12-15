"""One thing the assistant can know about a user: its shape and its words (REV-82,
REV-83, assistant 13).

``FactArgs`` is what a model writes, both in the ``remember`` tool and in the review
service's habits call. Its list is closed; only ``remember`` also takes a note, in the
user's own words. ``fact`` turns it into an area, a key and a stored value, and ``label``
turns a stored value back into the words the user reads.
Nothing here reads or writes PostgreSQL.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import Field, model_validator

from keep.assistant import blocks
from keep.assistant.operations import ToolArgs

AREAS = ("words", "usual", "style", "notes")
USUAL = ("period", "severities", "status", "objects", "order")
STYLE = ("length", "detail", "language")
MAX_WORD = 60
MAX_NAMES = 30
MAX_NOTE = 200

What = Literal[
    "word",
    "period",
    "severities",
    "status",
    "objects",
    "order",
    "length",
    "detail",
    "language",
]
Habit = Literal["period", "severities", "status", "objects", "order"]
NamesAre = Literal["objects", "applications", "components", "nodes", "sites", "people", "names"]
Severity = Literal["critical", "high", "medium", "low", "error", "major", "warning", "clear"]
# The fields each kind of fact takes; a word takes a meaning or names. Only ``remember``
# has the fields of a note.
FIELDS = {
    "word": ("word", "meaning", "names", "names_are"),
    "period": ("hours",),
    "severities": ("severities",),
    "status": ("status",),
    "objects": ("names", "names_are"),
    "order": ("order",),
    "length": ("length",),
    "detail": ("detail",),
    "language": ("language",),
    "note": ("note", "replaces"),
}
_QUOTES = "\"'`“”„‘’«»"


def line(text):
    """One line of plain text: control characters out, runs of spaces as one space."""
    return " ".join(blocks.clean(text).split())


def word_key(word):
    """How a word or phrase is compared: without case, extra spaces and quotes."""
    return line(word).strip(_QUOTES + " ").casefold()


class FactArgs(ToolArgs):
    what: What = Field(
        description=(
            "What is remembered. word: what a word or phrase of theirs means. What they "
            "usually look at: period, severities, status, objects, order. How they like "
            "answers: length, detail, language."
        )
    )
    word: str | None = Field(
        default=None, max_length=MAX_WORD, description="For word: the user's word or phrase."
    )
    meaning: str | None = Field(
        default=None,
        max_length=300,
        description="For word: what it means, in a few words. Leave it out when names say it.",
    )
    names: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=100)]] | None,
        Field(
            min_length=1,
            max_length=MAX_NAMES,
            description="For word or objects: the exact names it stands for.",
        ),
    ] = None
    names_are: NamesAre | None = Field(
        default=None, description="What the names are. Default: names."
    )
    hours: Annotated[int, Field(ge=1, le=720)] | None = Field(
        default=None, description="For period: the last this many hours, 1 to 720."
    )
    severities: Annotated[list[Severity], Field(min_length=1, max_length=8)] | None = Field(
        default=None, description="For severities."
    )
    status: Literal["firing", "acknowledged", "resolved"] | None = Field(
        default=None, description="For status."
    )
    order: Literal["newest", "oldest", "severity"] | None = Field(
        default=None, description="For order: what comes first; severity is most severe first."
    )
    length: Literal["short", "medium", "long"] | None = Field(
        default=None, description="For length."
    )
    detail: str | None = Field(
        default=None, max_length=120, description='For detail, such as "numbers first".'
    )
    language: str | None = Field(
        default=None, max_length=40, description="For language: its English name."
    )

    @model_validator(mode="after")
    def shape(self):
        given = {
            name
            for name in {field for fields in FIELDS.values() for field in fields}
            if getattr(self, name, None) is not None
        }
        allowed = FIELDS[self.what]
        if self.names and not any(map(line, self.names)):
            raise ValueError("names needs a name")
        extra = sorted(given - set(allowed))
        if extra:
            raise ValueError(f"{self.what} takes only {', '.join(allowed)}")
        if self.what == "word":
            if not self.word or not word_key(self.word):
                raise ValueError("word needs the user's word")
            if bool(self.meaning and line(self.meaning)) == bool(self.names):
                raise ValueError("word needs either meaning or names")
        elif self.what == "objects":
            if not self.names:
                raise ValueError("objects needs names")
        else:
            value = getattr(self, allowed[0])
            if not (line(value) if isinstance(value, str) else value):
                raise ValueError(f"{self.what} needs {allowed[0]}")
        return self


def _names(args):
    names = list(dict.fromkeys(line(name) for name in args.names if line(name)))
    return {"kind": args.names_are or "names", "names": names}


def fact(args):
    """(area, key, value) of one validated fact. A note's key says nothing: it stays when
    the note is forgotten, and when its words change."""
    if args.what == "note":
        return "notes", uuid4().hex, {"note": line(args.note)}
    if args.what == "word":
        value = {"term": line(args.word).strip(_QUOTES + " ")}
        value.update(_names(args) if args.names else {"meaning": line(args.meaning)})
        return "words", word_key(args.word), value
    if args.what == "period":
        return "usual", "period", {"hours": args.hours}
    if args.what == "severities":
        return "usual", "severities", {"severities": list(dict.fromkeys(args.severities))}
    if args.what == "objects":
        return "usual", "objects", _names(args)
    if args.what in ("status", "order"):
        return "usual", args.what, {args.what: getattr(args, args.what)}
    value = getattr(args, args.what)
    return "style", args.what, {args.what: line(value) if args.what != "length" else value}


def fact_key(what, word=None):
    """(area, key) that ``forget`` names."""
    if what == "word":
        return "words", word_key(word or "")
    return ("usual" if what in USUAL else "style"), what


# Words for people -----------------------------------------------------------------


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _short(names):
    """Up to five names as they are; more as the first four and how many are left."""
    return _and(names) if len(names) <= 5 else ", ".join(names[:4]) + f" and {len(names) - 4} more"


def _period(hours):
    if hours == 1:
        return "The last hour"
    if hours > 24 and hours % 24 == 0:
        return f"The last {hours // 24} days"
    return f"The last {hours} hours"


ORDERS = {"newest": "Newest first", "oldest": "Oldest first", "severity": "Most severe first"}


def _capital(text):
    return text[:1].upper() + text[1:]


def label(area, key, value):
    """(name, text, full): the bold part, what follows it, and the whole text when a
    long list was shortened. ``text`` starts with its own space or colon."""
    if area == "words":
        name = f"“{value['term']}”"
        if "names" not in value:
            return name, ": " + value["meaning"], None
        shown, whole = _short(value["names"]), _and(value["names"])
        return name, ": " + shown, (": " + whole) if whole != shown else None
    if area == "notes":
        return f"“{value['note']}”", "", None
    if key == "period":
        return _period(value["hours"]), " when you give no time", None
    if key == "severities":
        return _capital(_and(value["severities"])), " alerts first", None
    if key == "status":
        return _capital(value["status"]) + " alerts", " when you name no status", None
    if key == "objects":
        kind = value["kind"] if value["kind"] != "names" else "objects"
        shown, whole = _short(value["names"]), _and(value["names"])
        return f"Your usual {kind}", ": " + shown, (": " + whole) if whole != shown else None
    if key == "order":
        return ORDERS[value["order"]], " when you ask for a list", None
    if key == "length":
        return _capital(value["length"]) + " answers", "", None
    if key == "language":
        return "Answers in " + value["language"], "", None
    return _capital(value["detail"]), "", None


def receipt(area, key, value, *, forgotten=False, before=None):
    """(name, text) of a receipt: "“prod” means payments-eu", "“tonight” was …". A note
    that took another's place names it, because nothing else of the old one is left."""
    name, text, _ = label(area, key, value)
    if area == "notes" and before and before != value:
        text = " instead of " + label(area, key, before)[0]
    if area == "words":
        text = (" was " if forgotten else " means ") + text.removeprefix(": ")
    return name, text


def used(area, key, value):
    """The step's detail: what the assistant used, in a few words."""
    name, text, _ = label(area, key, value)
    if area != "words":
        return name + (text if key == "objects" else "")
    names = value.get("names")
    if names and len(names) > 2:
        kind = value["kind"]
        return f"{name} means {len(names)} {kind}"
    meaning = text.removeprefix(": ")
    return f"{name} means " + (meaning if len(meaning) <= 80 else meaning[:79] + "…")


def for_model(value):
    """A value as data for the model."""
    return {name: item for name, item in value.items() if name != "term"}


# Hebrew writes "in", "the", "from" and the like as letters in front of the word; "the"
# disappears after "in" and "to".
_PREFIX = "[ובהלמשכ]{0,3}-?"


def occurs(key, text):
    """Whether a known word stands in a text as whole words, whatever the case. Inside a
    name it means something else: pre-prod, prod-us and api.prod.internal aren't prod."""
    word = re.escape(key.removeprefix("ה") if len(key) > 2 else key)
    return (
        re.search(rf"(?<![\w.-]){_PREFIX}{word}(?![\w-]|\.\w)", " ".join(text.split()).casefold())
        is not None
    )
