"""Answer blocks built by keep-api (REV-79, assistant 4 and 5).

Model text is plain text. It becomes ``paragraph`` and ``list`` blocks: paragraphs
are separated by blank lines and lines starting with "- " are list items. Nothing is
evaluated as Markdown or HTML (SC 21); the client renders every segment as text.
An object reference ``[[type:id|label]]`` keeps its link only when a tool returned
that object in this chat; otherwise only its label is shown. Every other block is
built here from tool results, never from model text.
"""

from __future__ import annotations

import re
import unicodedata

REF_TYPES = ("alert", "incident", "preset", "dashboard", "rule", "maintenance")
_REF = re.compile(
    r"\[\[(" + "|".join(REF_TYPES) + r"):([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}"
    r"-[0-9a-f]{12})\|([^\[\]\n]{1,200})\]\]"
)
MAX_TEXT = 20000
MAX_BLOCKS = 60


def clean(text, limit=MAX_TEXT):
    """Plain text: control and format characters except newlines and tabs are removed."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    kept = "".join(
        char
        for char in text
        if char in "\n\t" or not unicodedata.category(char).startswith(("C", "Zl", "Zp"))
    )
    return kept[:limit]


def segments(line, known):
    result = []
    position = 0
    for match in _REF.finditer(line):
        if match.start() > position:
            result.append({"text": line[position : match.start()]})
        kind, identifier, label = match.groups()
        segment = {"text": label.strip() or label}
        if (kind, identifier) in known:
            segment["ref"] = {"type": kind, "id": identifier}
        result.append(segment)
        position = match.end()
    if position < len(line):
        result.append({"text": line[position:]})
    return result or [{"text": ""}]


def text_blocks(text, known):
    """Paragraph and list blocks of the model's plain text."""
    known = {tuple(item) for item in known}
    blocks = []
    for chunk in re.split(r"\n[ \t]*\n", clean(text).strip()):
        lines = [line.rstrip() for line in chunk.split("\n") if line.strip()]
        paragraph, items = [], []

        def flush_paragraph():
            if paragraph:
                blocks.append(
                    {"kind": "paragraph", "segments": segments(" ".join(paragraph), known)}
                )
                paragraph.clear()

        def flush_items():
            if items:
                blocks.append({"kind": "list", "items": [segments(item, known) for item in items]})
                items.clear()

        for line in lines:
            stripped = line.lstrip()
            if stripped.startswith("- "):
                flush_paragraph()
                items.append(stripped[2:].strip())
            else:
                flush_items()
                paragraph.append(stripped)
        flush_paragraph()
        flush_items()
    return blocks[:MAX_BLOCKS]


def plain(blocks):
    """The text of paragraph and list blocks, refs written back as [[type:id|label]]."""

    def line(parts):
        return "".join(
            f"[[{part['ref']['type']}:{part['ref']['id']}|{part['text']}]]"
            if part.get("ref")
            else part["text"]
            for part in parts
        )

    chunks = []
    for block in blocks or ():
        if block["kind"] == "paragraph":
            chunks.append(line(block["segments"]))
        elif block["kind"] == "list":
            chunks.append("\n".join("- " + line(item) for item in block["items"]))
    return "\n\n".join(chunks)


def results(kind, items):
    return {"kind": "results", "type": kind, "items": items}


def figures(items, period):
    return {"kind": "figures", "items": items, "period": period}


def cel(source, context, valid, matches=None):
    block = {"kind": "cel", "cel": source, "context": context, "valid": valid}
    if matches is not None:
        block["matches"] = matches
    return block


def timeline(items):
    return {"kind": "timeline", "items": items}


def actions(items):
    return {"kind": "actions", "items": items}
