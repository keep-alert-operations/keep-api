"""The name check of the problems list (REV-82, assistant 15).

The list is photographed for a coding agent outside the private network, so keep-api
refuses an entry that shares a name with the chat it came from, whatever the prompt
said. ``ChatNames`` holds what one chat may not give away, and ``found`` returns the
pieces of a text that must go.

Its limits are in the specification: a single ordinary word that stands as a name only in
what the user or an answer wrote, or a secret made of plain words, can't be recognised.
"""

from __future__ import annotations

from functools import cache
import itertools
import re

# The made-up people of the examples.
MADE_UP = {"alex", "sam"}
RUN = 6  # words in a row from a user's message
MAX_NAME = 300

ALWAYS = (
    re.compile(r"[a-z][a-z0-9+.-]*://\S+", re.I),
    re.compile(r"\bwww\.\S+", re.I),
    re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*"),
    re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{0,4}(?![\w:])", re.I),
    re.compile(r"\b(?=[\w.-]*[a-z])[\w-]+(?:\.[\w-]+){2,}\b", re.I),  # a host name
    re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{12,}\b", re.I),
    re.compile(r"\d{6,}"),
    re.compile(r"\b\d{2,4}-\d{3}-\d{4}\b"),  # a phone number
    re.compile(r"(?<![\w/])(?:/[\w.-]+){2,}"),  # a file path
)
# Numbers, times, dates and durations: never a name on their own.
PLAIN = re.compile(
    r"""[#~+-]?\d[\d.,:/-]*%?                                  # 14, 5,000, 22:00, 2026-12-15
      |\d{4}-\d{2}-\d{2}t[\d:.]+(?:z|[+-][\d:]+)?
      |\d{1,2}(?::\d{2})?(?:am|pm)
      |(?:\d+(?:\.\d+)?(?:ms|s|sec|secs|m|min|mins|h|hr|hrs|d|w|x|k|kb|mb|gb|tb|st|nd|rd|th))+
      |p\d{2,3}                                                # a percentile
      |v\d                                                     # Keep's own v1 and v2
    """,
    re.X,
)
_PART = re.compile(r"[^\W_]+")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_LETTERS = re.compile(r"(?<![^\W_])[^\W\d_]{2,}(?![^\W_])")
_TOKEN = re.compile(r"[^\s\"“”«»„()\[\]{}<>,;!?|=/\\]+")
_WORD = re.compile(r"\d+(?:[.,:]\d+)+|[^\W_]+(?:'[^\W_]+)?")  # a time is one word
_LATIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_CEL = re.compile(r"([A-Za-z_]\w*)|\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'")

# Ordinary words that make up hyphenated words, filters and titles without naming
# anything: function words, numbers, time, and what Keep and its neighbours are about.
WORDS = frozenset(
    """a about above after again ago all already also an and another any are as ask asked at
    away back bad based be because been before being below best between big both but by call
    came can change changed check close common could cross day days did different do does done
    down due each early either else end ended even ever every few first five follow for found
    four free friendly from full get give given go good got had half hand has have he her here
    high higher his hour hours how i if in into is it its just keep kind know known last late
    later least left less level like line list little long longer look looking low lower made
    main make many may me mean means mid minute minutes mine missing month months more morning
    most much multi must my near need needs never new newer newest next night no non none noon
    not nothing now of off often ok old older oldest on once one ones only open opened or order
    other our out over own owner owned part past per point post pre quick quiet range re read
    ready real recent related right run running same say second seconds see self semi set short
    should show shown side since single six size small so some sort start started step still
    stop stopped sub such sure take ten than that the their them then there these they thing
    things this those three through time timed times to today together tomorrow tonight too top
    two type under unknown until up upon us use used user users using usual value very view wait
    was way we week weekend weeks well went were what when where which while who whole why wide
    will with within without word words work working wrong year years yes yesterday yet you your
    zone
    january february march april june july august september october november december
    monday tuesday wednesday thursday friday saturday sunday utc gmt
    access account acknowledge acknowledged action active activity admin administrator alert
    alerting alerts answer answers api app application applications approval approve approved
    assign assigned assignee assistant assistants attached attribute audit auto automatic
    browser cancel card cards case cel chart chat chats clear closed cluster code column comment
    component components condition connect configuration correlate correlated correlation count
    counter counts create created critical custom dashboard dashboards data database date default
    delete deleted deploy deployment description detail details directory disable disabled dismiss
    dismissal dismissed duplicate duration edit editor empty enable enabled environment equal
    error errors event events expression fail failed false feed field fields filter filtered
    filters fingerprint fire fired firing fix fixed flapping flow global grafana graph group
    grouped grouping groups health history host hosts id ids image impact incident incidents
    info input instance integration issue issues job json key kubernetes label labels latest
    link linked linux live load log login logs maintenance major manual match matched matches
    matching medium member membership message messages metric metrics minor mode monitor
    monitoring mute name named names network no node nodes noise noisy note notes notification
    null number object objects occurrence operator operators option output page pages panel
    panels pending people period permission person ping pod preset presets preview priority
    problem problems process product production project prometheus proposal provider query
    question queue rate reason received recover recovered refresh region release remove removed
    reopen reopened report reports request requests resolve resolved resource response restart
    result results review role rule rules schedule scope screen search section select selected
    selection server servers service servicenow services setting settings severity shift signal
    silence silenced site sites snooze source sources stack staging state status storage store
    string sum summary super support suppress suppressed suppression system table tag tags target
    team teams tenant tenants test text threshold ticket tickets timeline timestamp timezone
    title total trend trigger triggered true ui unacknowledged unassigned unique unlink unowned
    unresolved update updated url version warning warnings web widget window windows
    csv english excel hebrew pdf""".split()
)
# Ordinary words joined to one of these name something: web-server, Order Service.
THINGS = frozenset(
    """api app application cluster component database deployment host instance job kubernetes
    linux network node pod process queue resource server service site stack storage store
    system web""".split()
)
# Unless one of these says that they only describe: server-side, per-host, all services.
AROUND = frozenset(
    """a all an and any as at based by cross each every for from in into its level more multi my
    no non not of on one only or other our out over own per post pre same self side single some
    that the their these this those to type under up which wide with within without your""".split()
)
# Words that a number follows without making a name: top-10, UTC+2, december-2026.
COUNTED = AROUND | frozenset(
    """first last next past top utc gmt january february march april june july august september
    october november december""".split()
)
# The fields whose values in a filter are names, whatever word they are.
NAMING = {"application", "component", "key_field", "node_name", "object", "operator", "site"}


class Sure(str):
    """Certainly a name, whatever words it is made of: the value of a ``NAMING`` field in a
    filter, or the title of an alert or an incident."""


@cache
def own():
    """Keep's own fields, their values, its tools and their arguments."""
    from keep.cel.catalog import FIELDS

    from keep.assistant.tools import TOOLS

    found = set()

    def walk(schema):
        if isinstance(schema, dict):
            found.update(schema.get("properties") or ())
            found.update(v for v in schema.get("enum") or () if isinstance(v, str))
            for value in schema.values():
                walk(value)
        elif isinstance(schema, list):
            for value in schema:
                walk(value)

    for tool in TOOLS.values():
        walk(tool.spec()["parameters"])
        found.add(tool.name)
    for name, field in FIELDS.items():
        found.update((name, *(v for v in getattr(field, "values", None) or () if v)))
    return frozenset(str(name).casefold() for name in found)


@cache
def allowed():
    """``WORDS`` with every word of Keep's own names."""
    return WORDS | {part.casefold() for name in own() for part in _parts(name)}


def _parts(text):
    """The words of a name: split at separators and inner capitals."""
    return [piece for part in _PART.findall(text) for piece in _CAMEL.split(part) if piece]


def _harmless(text):
    """Whether a name is only ordinary words, numbers and the made-up people."""
    text = text.casefold()
    if PLAIN.fullmatch(text):
        return True
    words, known = _PART.findall(text), allowed() | MADE_UP
    return all(word in known or word.isdigit() for word in words) and not _built(text, words)


def _built(text, words):
    """Whether ordinary words together name something: web-server, node-7, Order Service."""
    if len(words) < 2 or any(name in own() for name in (text, *text.split(".")) if "_" in name):
        return False
    if words[-1].isdigit() and not words[-2].isdigit() and words[-2] not in COUNTED:
        return True
    return not AROUND.intersection(words) and any(
        word in THINGS or word.removesuffix("s") in THINGS for word in words
    )


def _identifier(token):
    """A word with a hyphen, dot, underscore, digit or inner capitals."""
    return any(c.isalpha() for c in token) and bool(
        re.search(r"[\w][-._][\w]|\d", token) or _CAMEL.search(token)
    )


def _tokens(text):
    for token in _TOKEN.findall(text.replace("’", "'").replace("‘", "'")):
        token = token.strip(".,:;'`*#@-_").removesuffix("'s")
        if token:
            yield token


def _proper(text):
    """Capitalised words inside a sentence: "timeouts in Haifa"."""
    for match in _LETTERS.finditer(text):
        before = text[: match.start()].rstrip(" \t\"'“‘(")
        if match.group()[0].isupper() and before and before[-1] not in ".!?:;-–•\n":
            yield match.group()


def _pairs(name):
    """Two words in a row that aren't ordinary: part of a title still names it."""
    words, known = _PART.findall(name), allowed()
    for pair in itertools.pairwise(words):
        if not any(word.casefold() in known or word.isdigit() for word in pair):
            yield " ".join(pair)


def _words(text):
    return [word.casefold() for word in _WORD.findall(text.replace("’", "'"))]


def literals(source):
    """The quoted values of a CEL expression; ``Sure`` ones stand with a ``NAMING`` field."""
    naming = False
    for word, double, single in _CEL.findall(source or ""):
        if not word:
            yield (Sure if naming else str)(double or single)
        elif word in own():
            naming = word in NAMING


def strings(value, key=""):
    """Every string of a stored value, with the key that holds it."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from strings(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item, key)
    elif isinstance(value, str):
        yield key, value


# Keys whose strings are Keep's own words or IDs.
_OWN = {"id", "ids", "kind", "type", "op", "section", "state", "outcome", "code", "icon"}
_QUOTED = re.compile(r"“([^”]+)”")


def _named(value):
    """The names a stored value gives away: its strings, and of a filter the literals."""
    for key, text in strings(value):
        if key in _OWN or key.endswith(("_id", "_ids")):
            continue
        if "cel" in key or "==" in text or " in [" in text:
            yield from literals(text)
        else:
            yield text


def _known(text):
    """The names in what Keep says about a known word: “prod” means payments-eu."""
    return _QUOTED.findall(text) + re.split(r", | and ", re.split(r" means | was |: ", text)[-1])


def _reply(body):
    """(names, texts) of one stored reply."""
    names, texts = [], [body.get("model_text") or ""]
    for step in body.get("steps") or ():
        detail = step.get("detail") or ""
        if step.get("detail_kind") == "cel":
            names += literals(detail)
        elif step.get("detail_kind") == "memory":
            for item in detail.split("; "):
                names += _known(item)
        texts.append(detail)
    for block in body.get("blocks") or ():
        texts += [text for _, text in strings(block)]
        kind = block["kind"]
        if kind in ("paragraph", "list"):
            lines = [block["segments"]] if kind == "paragraph" else block["items"]
            names += [part["text"] for line in lines for part in line if part.get("ref")]
        elif kind == "results":
            names += [Sure(item["title"]) for item in block["items"]]
        elif kind == "figures":
            names += [item["label"] for item in block["items"]]
        elif kind == "cel":
            names += literals(block["cel"])
        elif kind == "memory":
            names += _known((block.get("name") or "") + (block.get("text") or ""))
    return names, texts


def _change(document):
    """(names, people) of one stored proposal."""
    names, people = [], []
    for item in document["items"]:
        target = item["target"]
        title = target.get("title") or ""
        names.append(Sure(title) if target["type"] in ("alert", "incident") else title)
        for row in item.get("fields") or ():
            values = [row.get(key) for key in ("old", "new", "text")]
            if row.get("kind") == "cel_diff":
                for _, text in strings(values):
                    names += literals(text)
                continue
            names += _named(values)
            people += [v["name"] for v in values if isinstance(v, dict) and "is_you" in v]
    return names, people


def of_chat(messages, proposals, *, tenants, people):
    """The ``ChatNames`` of a stored chat: its message and proposal rows, the names of its
    tenants and of its people."""
    names, texts, users, people = list(tenants), [], [], list(people)
    for row in messages:
        body = row["body"]
        if row["role"] == "user":
            users.append(body.get("text", ""))
            # The object on the screen: "Incident: Payment timeouts in Haifa".
            what, _, title = (body.get("context_label") or "").partition(": ")
            names.append(Sure(title) if what in ("Alert", "Incident") else title)
            names += _named(body.get("screen"))
            for entry in (body.get("turn") or {}).get("tools") or ():
                names += _named(entry.get("arguments"))
        else:
            found, read = _reply(body)
            names += found
            texts += read
    for proposal in proposals:
        texts.append(proposal["title"])
        found, persons = _change(proposal["items"])
        names += found
        people += persons
    return ChatNames(names=names, people=people, texts=texts, users=users)


class ChatNames:
    """What one chat may not give away.

    ``names`` come from its results, filters and tool arguments, ``people`` are display
    names or single words of them, ``texts`` are all its messages and ``users`` the
    user's own."""

    def __init__(self, *, names=(), people=(), texts=(), users=()):
        self.patterns = {}
        for name in names:
            self._add(name)
            for pair in _pairs(str(name)):
                self._add(pair)
        for person in people:
            self._add(person)
            for part in _PART.findall(person):
                if len(part) > 1 and not part.isdigit():
                    self._add(part)
        for text in map(str, (*texts, *users, *names)):
            for word in _proper(text):
                self._add(word)
            for token in _tokens(text):
                # A host name also gives away its labels, and a Hebrew prefix isn't
                # part of the name it stands before ("ב-checkout-api").
                for piece in {token, *token.split("."), *_LATIN.findall(token)}:
                    if _identifier(piece):
                        self._add(piece)
        self.runs = {
            tuple(words[at : at + RUN])
            for words in map(_words, users)
            for at in range(len(words) - RUN + 1)
        }

    def _add(self, name):
        sure = isinstance(name, Sure)
        name = " ".join(str(name).split()).strip(".,:;'`\"“”‘’ ")
        parts = _parts(name)
        if not name or len(name) > MAX_NAME or not parts:
            return
        if AROUND.issuperset({part.casefold() for part in parts} - {"global"}):
            return
        if _harmless(name) and not (sure and any(part.isalpha() for part in parts)):
            return
        # "checkout-api" also stands as "Checkout API" and "checkoutApi".
        key = tuple(part.casefold() for part in parts)
        if key not in self.patterns:
            self.patterns[key] = re.compile(
                r"(?<![^\W_])" + r"[\W_]*".join(map(re.escape, parts)) + r"(?![^\W_])", re.I
            )

    def found(self, text):
        """The pieces of ``text`` that give something away, in their order."""
        hits = [match for pattern in ALWAYS for match in pattern.finditer(text)]
        hits += [match for pattern in self.patterns.values() for match in pattern.finditer(text)]
        pieces = [match.group() for match in sorted(hits, key=lambda match: match.start())]
        # A name the chat spells in another script, such as Hebrew, matches nothing above.
        # A quotation mark opens a sentence here, as in: an incident “Slow checkout”.
        pieces += [w for w in _proper(re.sub('[“‘"]', ". ", text)) if not _harmless(w)]
        words = _words(text)
        for at in range(len(words) - RUN + 1):
            if tuple(words[at : at + RUN]) in self.runs:
                pieces.append(" ".join(words[at : at + RUN]))
                break
        return list(dict.fromkeys(pieces))
