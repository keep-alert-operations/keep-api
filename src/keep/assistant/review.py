"""The assistant's review service (REV-82, assistant 14; worker scope 7).

``python -m keep.assistant.review`` runs from the Product API image as its own
deployment, signed in to PostgreSQL through the role ``keep_assistant_review``. It takes
one finished chat at a time, asks the model what the assistant got wrong and what the
user's own messages show about how they work, and stores both with the review mark in one
transaction. No transaction is open during a model call.

While the assistant isn't configured the process stays up, ready and idle. A separate
task keeps the health file, the claim's lease and the heartbeat fresh, so a long model
call doesn't look like a stopped service.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
import json
import logging
import re
import signal
from time import monotonic
from uuid import uuid4

from keep.config import ASSISTANT_REVIEW_ROLE, Settings
from keep.db import Database
from keep.observability import Repeats, configure_logging, log_event, start_metrics_server
from keep.observability.metrics import counter, gauge
from keep.worker_health import WorkerHealth

from keep.assistant import habits, memory, names, problems, store
from keep.assistant.providers import ModelUnavailable
from keep.assistant.runtime import MODEL_SECONDS, configure

# Named, not __name__: run with ``-m`` the module is ``__main__``.
log = logging.getLogger("keep.assistant.review")

IDLE = "15 minutes"  # after a chat's last activity
LEASE = "10 minutes"
RETRY = "60 seconds"
MAX_TRIES = 3
CONTEXT = 10  # earlier messages given to explain the new ones
NEW = 30  # new messages of one review; a longer chat is reviewed in parts
CALL_SECONDS = 120
POLL_SECONDS = 30
OUTAGE_SECONDS = 60
HEALTH_SECONDS = 5
SIGNS_SECONDS = 30
EXPIRE_SECONDS = 3600
UNAVAILABLE, MALFORMED = "assistant_model_unavailable", "malformed_answer"

LISTED = gauge(
    "keep_assistant_problems", "Assistant problems, by status and type.", ("state", "kind")
)
WAITING = gauge("keep_assistant_chats_waiting", "Finished chats not reviewed yet.")
OLDEST = gauge("keep_assistant_oldest_wait_seconds", "How long the oldest of them has waited.")
REFUSED = counter(
    "keep_assistant_entries_refused_total",
    "New problems dropped because they still held a name after one rewrite.",
)


class ReviewFailed(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# PostgreSQL --------------------------------------------------------------------------

# A chat waits for review when its user wrote something new since the service first
# started, nothing happened in it for a while (a turn ends within two minutes of its
# message, so none can be running) and no change waits for approval. A chat that is being
# reviewed still waits, so the page doesn't look healthy while the model hangs.
WAITS = f"""FROM assistant_chats c LEFT JOIN assistant_chat_reviews r ON r.chat_id=c.id
  WHERE c.updated_at>clock_timestamp()-interval '{store.WINDOW}'
  AND c.updated_at<=clock_timestamp()-interval '{IDLE}'
  AND EXISTS(SELECT 1 FROM assistant_messages m WHERE m.tenant_id=c.tenant_id
    AND m.chat_id=c.id AND m.role='user' AND m.seq>coalesce(r.reviewed_seq,-1)
    AND m.created_at>=(SELECT first_started_at FROM assistant_review_control))
  AND NOT EXISTS(SELECT 1 FROM assistant_proposals p WHERE p.tenant_id=c.tenant_id
    AND p.chat_id=c.id AND (p.state='pending' AND p.expires_at>clock_timestamp()
      OR p.state='approving' AND p.expires_at>clock_timestamp()-interval '{IDLE}'
      OR p.decided_at>clock_timestamp()-interval '{IDLE}'))"""


def take_turns(conn):
    """Claiming a chat and storing its review never overlap, also between two copies."""
    key = hashlib.sha256(b"assistant-review").digest()[:8]
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (int.from_bytes(key, signed=True),))


def start(conn):
    """Messages sent before the first start are never reviewed (user decision)."""
    conn.execute(
        "UPDATE assistant_review_control SET"
        " first_started_at=coalesce(first_started_at,clock_timestamp())"
    )


@dataclass
class Review:
    """One claimed chat and what the model is asked about it."""

    claim: str
    chat: dict
    first_new: int = 0
    rows: list = field(default_factory=list)  # context first, then the new messages
    proposals: list = field(default_factory=list)
    names: names.ChatNames | None = None
    listed: list = field(default_factory=list)
    messages: list = field(default_factory=list)  # the user's own, for the habits call
    read_at: object = None
    cleared_at: object = None

    @property
    def chat_id(self):
        return str(self.chat["id"])


def claim(conn):
    """The next chat to review under a new lease, or None."""
    take_turns(conn)
    chat = conn.execute(
        "SELECT c.*,coalesce(r.reviewed_seq,-1) AS reviewed_seq "
        + WAITS
        + " AND (r.lease_until IS NULL OR r.lease_until<=clock_timestamp())"
        " AND (r.next_try_at IS NULL OR r.next_try_at<=clock_timestamp())"
        " ORDER BY c.updated_at,c.id LIMIT 1"
    ).fetchone()
    if chat is None:
        return None
    review = Review(str(uuid4()), chat)
    conn.execute(
        f"""INSERT INTO assistant_chat_reviews(chat_id,tenant_id,claimed_by,lease_until)
        VALUES(%s,%s,%s,clock_timestamp()+interval '{LEASE}')
        ON CONFLICT (chat_id) DO UPDATE SET claimed_by=excluded.claimed_by,
          lease_until=excluded.lease_until""",
        (chat["id"], chat["tenant_id"], review.claim),
    )
    return review


def read(conn, review):
    """Everything the two calls need, read before the first one. What the user wrote since
    the chat was claimed stays for its next review: its turn may be running."""
    chat = review.chat
    tenant, principal = chat["tenant_id"], chat["principal_id"]
    control = conn.execute(
        "SELECT first_started_at,clock_timestamp() AS now FROM assistant_review_control"
    ).fetchone()
    first, review.read_at = control["first_started_at"], control["now"]
    review.cleared_at = memory.cleared_at(conn, tenant, principal)
    every = [
        row
        for row in store.messages(conn, tenant, chat["id"], replaced=True)
        if row["created_at"] <= chat["updated_at"]
    ]
    sent = [row for row in every if row["created_at"] >= first]
    fresh = _questions_first([row for row in sent if row["seq"] > chat["reviewed_seq"]])
    part = fresh[:NEW]
    for row in fresh[NEW:]:  # with the reply to its last message
        if row["role"] == "user":
            break
        part.append(row)
    review.first_new = part[0]["seq"]
    before = [row for row in sent if row["seq"] < review.first_new]
    review.rows = _questions_first(before[-CONTEXT:]) + part
    proposals = store.proposals(conn, tenant, chat["id"])
    shown = {row["id"] for row in review.rows}
    review.proposals = [row for row in proposals if row["message_id"] in shown]
    review.names = _names(conn, chat, every, proposals)
    review.listed = problems.listed(conn)
    review.messages = _spoken(conn, tenant, principal, first)


def _questions_first(rows):
    """``rows`` from the first user message on: a reply is nothing without its question."""
    at = next((at for at, row in enumerate(rows) if row["role"] == "user"), len(rows))
    return rows[at:]


def _spoken(conn, tenant, principal, first):
    """The user's own messages from their last chats in the tenant, by chat. One sent with
    a suggested reply counts as its button's label: the user has read nothing else of it."""
    rows = conn.execute(
        f"""WITH spoken AS (
          SELECT m.chat_id,m.seq,m.created_at,m.body->>'text' AS text,c.updated_at
          FROM assistant_messages m JOIN assistant_chats c
            ON c.tenant_id=m.tenant_id AND c.id=m.chat_id
          WHERE c.tenant_id=%(tenant)s AND c.principal_id=%(principal)s AND m.role='user'
          AND c.updated_at>clock_timestamp()-interval '{store.WINDOW}'
          AND m.created_at>clock_timestamp()-interval '{store.WINDOW}'
          AND m.created_at>=%(first)s
          AND m.created_at>coalesce((SELECT cleared_at FROM assistant_memory_resets
            WHERE tenant_id=%(tenant)s AND principal_id=%(principal)s),'-infinity')),
        latest AS (SELECT chat_id,max(updated_at) AS at FROM spoken GROUP BY chat_id
          ORDER BY at DESC LIMIT {habits.CHATS}),
        kept AS (SELECT s.* FROM spoken s JOIN latest USING(chat_id)
          ORDER BY s.created_at DESC LIMIT {habits.MESSAGES})
        SELECT * FROM kept
        ORDER BY min(created_at) OVER (PARTITION BY chat_id),chat_id,seq""",
        {"tenant": tenant, "principal": principal, "first": first},
    ).fetchall()
    chats = {row["chat_id"] for row in rows}
    replies = {chat: store.replies_with_buttons(conn, tenant, chat) for chat in chats}
    for row in rows:
        # Only buttons it could have been sent with: a later one would replace typed words.
        before = [reply for reply in replies[row["chat_id"]] if reply["seq"] < row["seq"]]
        row["text"] = memory.as_read(memory.offered(before), row["text"])
    return rows


def _names(conn, chat, every, proposals):
    """What an entry about this chat may not hold."""
    text = " ".join(value for row in every for _, value in names.strings(row["body"])).casefold()
    tenants = [
        row["name"]
        for row in conn.execute("SELECT id,name FROM tenants").fetchall()
        if row["id"] == chat["tenant_id"] or row["name"].casefold() in text
    ]
    user = conn.execute(
        "SELECT display_name FROM principals WHERE id=%s", (chat["principal_id"],)
    ).fetchone()
    # People are often named by one word: a word of the chat that is part of a
    # person's name in Keep counts as a name.
    people = conn.execute(
        """SELECT DISTINCT part FROM principals,
          regexp_split_to_table(lower(display_name),'[^[:alpha:]]+') AS part
        WHERE char_length(part)>1 AND part=ANY(%s)""",
        (sorted(set(re.findall(r"[^\W\d_]+", text))),),
    ).fetchall()
    return names.of_chat(
        every,
        proposals,
        tenants=tenants,
        people=[user["display_name"], *(row["part"] for row in people)],
    )


def save(conn, review, found, learned):
    """Store a review and its mark; the log outcomes, or None when another copy has the
    chat now. Habits are dropped when the user cleared everything meanwhile."""
    take_turns(conn)
    mine = conn.execute(
        "UPDATE assistant_chat_reviews SET reviewed_seq=%s,tries=0,failed_at=NULL,"
        "next_try_at=NULL,claimed_by=NULL,lease_until=NULL"
        " WHERE chat_id=%s AND claimed_by=%s AND lease_until>clock_timestamp() RETURNING chat_id",
        (review.rows[-1]["seq"], review.chat["id"], review.claim),
    ).fetchone()
    if mine is None:
        return None
    tenant, principal = review.chat["tenant_id"], review.chat["principal_id"]
    seen, kept = problems.save(conn, found, principal), []
    if learned:
        memory.lock(conn, tenant, principal)
        if memory.cleared_at(conn, tenant, principal) == review.cleared_at:
            kept = memory.learn(conn, tenant, principal, learned)
    conn.execute("UPDATE assistant_review_control SET last_review_at=clock_timestamp()")
    return seen, kept


def fail(conn, review, code):
    """Give the chat back; whether it was given up. A try counts when the answer was
    unusable, or when the model answered other calls since this chat last failed: an
    outage isn't the chat's fault."""
    row = conn.execute(
        f"""UPDATE assistant_chat_reviews SET
          tries=tries+(%(unusable)s OR coalesce(failed_at<(SELECT last_success_at
            FROM assistant_review_control),false))::int,
          failed_at=clock_timestamp(),next_try_at=clock_timestamp()+interval '{RETRY}',
          claimed_by=NULL,lease_until=NULL
        WHERE chat_id=%(chat)s AND claimed_by=%(claim)s RETURNING tries""",
        {"unusable": code != UNAVAILABLE, "chat": review.chat["id"], "claim": review.claim},
    ).fetchone()
    if row is None or row["tries"] < MAX_TRIES:
        return False
    conn.execute(
        "UPDATE assistant_chat_reviews SET reviewed_seq=(SELECT max(seq) FROM assistant_messages"
        " WHERE tenant_id=%s AND chat_id=%s AND created_at<=%s),tries=0,failed_at=NULL,"
        "next_try_at=NULL WHERE chat_id=%s",
        (review.chat["tenant_id"], review.chat["id"], review.chat["updated_at"], review.chat["id"]),
    )
    return True


def release(conn, review):
    """Give the chat back untouched: the service is stopping."""
    conn.execute(
        "UPDATE assistant_chat_reviews SET claimed_by=NULL,lease_until=NULL"
        " WHERE chat_id=%s AND claimed_by=%s",
        (review.chat["id"], review.claim),
    )


def answered(conn, ok):
    """Whether the model's last answer was usable, for the page of assistant 15."""
    conn.execute(
        "UPDATE assistant_review_control SET last_success_at=clock_timestamp(),failing_since=NULL"
        if ok
        else "UPDATE assistant_review_control SET"
        " failing_since=coalesce(failing_since,clock_timestamp())"
    )


def signs(conn, review):
    """Renew the lease, write the heartbeat and read what the gauges show."""
    if review is not None:
        conn.execute(
            f"UPDATE assistant_chat_reviews SET lease_until=clock_timestamp()+interval '{LEASE}'"
            " WHERE chat_id=%s AND claimed_by=%s AND lease_until>clock_timestamp()",
            (review.chat["id"], review.claim),
        )
    control = conn.execute(
        f"""UPDATE assistant_review_control SET heartbeat_at=clock_timestamp(),
          (waiting_chats,oldest_waiting_at)=(SELECT count(*),min(c.updated_at)+interval '{IDLE}'
          {WAITS})
        RETURNING waiting_chats,
          extract(epoch FROM clock_timestamp()-oldest_waiting_at)::float AS oldest"""
    ).fetchone()
    counts = conn.execute(
        "SELECT state,type,count(*) AS n FROM assistant_problems GROUP BY state,type"
    ).fetchall()
    return control, {(row["state"], row["type"]): row["n"] for row in counts}


# The service -------------------------------------------------------------------------


class Service:
    def __init__(self, db, client, health):
        self.db, self.client, self.health = db, client, health
        self.stopping = asyncio.Event()
        self.review = None
        self.repeats = Repeats()

    async def unit(self, run, *args):
        """One short transaction in a worker thread."""

        def work():
            with self.db.transaction() as conn:
                return run(conn, *args)

        return await asyncio.to_thread(work)

    async def pause(self, seconds):
        try:
            async with asyncio.timeout(seconds):
                await self.stopping.wait()
        except TimeoutError:
            pass

    # The model calls ----------------------------------------------------------------

    async def ask(self, system, question, tool, usable):
        """The answer of one call, given through ``tool`` and read by ``usable``."""
        code, started = UNAVAILABLE, monotonic()
        try:
            async with asyncio.timeout(CALL_SECONDS):
                reply = await self.client.complete(
                    system, [{"role": "user", "text": question}], [tool], timeout=CALL_SECONDS
                )
            code = MALFORMED
            for call in reply.tool_calls:
                value = usable(call.arguments) if call.name == tool["name"] else None
                if value is not None:
                    await self.unit(answered, True)
                    return value
        except TimeoutError:
            pass
        except ModelUnavailable as error:
            if str(error).startswith("malformed"):
                code = MALFORMED
        finally:
            MODEL_SECONDS.labels(self.client.provider).observe(monotonic() - started)
        await self.unit(answered, False)
        raise ReviewFailed(code)

    async def find_problems(self, review):
        """(the problems to store, how many entries the name check dropped)."""
        given, rest = review.listed[: problems.LISTED], review.listed[problems.LISTED :]
        text, labels = problems.transcript(
            review.rows, review.proposals, review.first_new, review.read_at
        )
        reported = await self.ask(
            problems.PROMPT,
            problems.question(text, given),
            problems.REPORT,
            lambda answer: problems.entries(answer, "problems", problems.Found),
        )
        found = problems.accepted(
            reported, labels, review.first_new, {row["number"] for row in given}
        )
        new = [problem for problem in found if problem.number is None]
        refused = [p for p in new if problems.refused(p, review.names)]
        if refused:
            await self.rewrite(refused, review.names)
        dropped = [p for p in refused if problems.refused(p, review.names)]
        await self.match([p for p in new if p not in dropped], rest)
        return [p for p in found if p not in dropped], len(dropped)

    async def rewrite(self, refused, chat_names):
        """The one chance to write refused entries again."""
        words = [
            f"Entry {at}: {json.dumps(problems.refused(problem, chat_names), ensure_ascii=False)}"
            for at, problem in enumerate(refused, 1)
        ]
        answer = await self.ask(
            problems.REWRITE_PROMPT,
            problems.numbered(refused) + "\n\nMay not be in it:\n" + "\n".join(words),
            problems.REWRITE,
            lambda given: problems.entries(given, "entries", problems.Rewritten),
        )
        for entry in answer:
            texts = problems.texts_of(entry)
            if 1 <= entry.entry <= len(refused) and all(texts.values()):
                refused[entry.entry - 1].texts = texts

    async def match(self, new, rest):
        """Compare new entries with the listed ones the model hasn't seen, the fixed and
        dismissed ones first."""
        rest = sorted(rest, key=lambda row: row["state"] == "open")
        for at in range(0, len(rest), problems.LISTED):
            left = [problem for problem in new if problem.number is None]
            if not left:
                return
            part = rest[at : at + problems.LISTED]
            answer = await self.ask(
                problems.MATCH_PROMPT,
                f"Listed problems:\n{problems.listing(part)}\n\nNew entries:\n"
                + problems.numbered(left),
                problems.MATCHES,
                lambda given: problems.entries(given, "matches", problems.Match),
            )
            numbers = {row["number"] for row in part}
            for entry in answer:
                if 1 <= entry.entry <= len(left) and entry.number in numbers:
                    left[entry.entry - 1].number = entry.number

    async def find_habits(self, review):
        # A habit needs two chats, so one chat alone isn't worth a call.
        if len({row["chat_id"] for row in review.messages}) < 2:
            return []
        text, labels = habits.question(review.messages)
        found = await self.ask(habits.PROMPT, text, habits.REPORT, habits.read)
        return habits.accepted(found, labels)

    # One review ----------------------------------------------------------------------

    async def run_one(self, review):
        """Review a claimed chat; how long to wait before the next one."""
        started, code, counts, wait = monotonic(), None, {}, 0
        self.review = review
        try:
            await self.unit(read, review)
            found, refused = await self.find_problems(review)
            learned = await self.find_habits(review)
            stored = await self.unit(save, review, found, learned)
            outcome = "lost" if stored is None else "reviewed"
            if stored is not None:
                counts = {
                    "problems": len(found),
                    "refused": refused,
                    "learned": self.record(stored, refused),
                }
        except asyncio.CancelledError:
            await asyncio.shield(self.unit(release, review))
            raise
        except Exception as error:
            if isinstance(error, ReviewFailed):
                code = error.code
                wait = OUTAGE_SECONDS if code == UNAVAILABLE else 0
            else:
                code = "assistant_review_failed"
                log.exception("An assistant review failed")
            outcome = "given_up" if await self.unit(fail, review, code) else "failed"
        finally:
            self.review = None
        log_event(
            log,
            "assistant_review",
            ok=False if code else None,
            chat_id=review.chat_id,
            outcome=outcome,
            error_code=code,
            duration=round(monotonic() - started, 3),
            **counts,
        )
        return wait

    def record(self, stored, refused):
        """The events of a stored review; how many items were learned."""
        seen, kept = stored
        REFUSED.inc(refused)
        for number, outcome, kind in seen:
            log_event(log, "assistant_problem", problem_number=number, outcome=outcome, reason=kind)
        memory.record(kept)
        return len(kept)

    async def reviews(self):
        expired = None
        while not self.stopping.is_set():
            wait = POLL_SECONDS
            try:
                if expired is None or monotonic() - expired >= EXPIRE_SECONDS:
                    for area, count in (await self.unit(memory.expire)).items():
                        memory.record([("expired", area)], count=count)
                    expired = monotonic()
                review = await self.unit(claim)
                if review is not None:
                    wait = await self.run_one(review)
            except Exception as error:
                self.unavailable(error)
            await self.pause(wait)

    async def show_signs(self):
        """The health file every few seconds; lease, heartbeat and gauges twice a minute."""
        due = 0
        while not self.stopping.is_set():
            if monotonic() >= due:
                try:
                    control, counts = await self.unit(signs, self.review)
                    WAITING.set(control["waiting_chats"])
                    OLDEST.set(max(control["oldest"] or 0, 0))
                    for state in problems.STATES:
                        for kind in problems.TYPES:
                            LISTED.labels(state, kind).set(counts.get((state, kind), 0))
                    self.health.publish(ready=True)
                    self.repeats.clear("assistant_review_unavailable")
                except Exception as error:
                    self.unavailable(error)
                due = monotonic() + SIGNS_SECONDS
            self.health.publish()
            await self.pause(HEALTH_SECONDS)

    def unavailable(self, error):
        """PostgreSQL can't be used now: said when it starts, then once a minute."""
        self.health.publish(ready=False)
        count = self.repeats.due("assistant_review_unavailable")
        if count:
            log_event(
                log,
                "worker_capability_unavailable",
                exc=error,
                role=ASSISTANT_REVIEW_ROLE,
                repeats=count,
            )

    async def run(self):
        while not self.stopping.is_set():
            try:
                await self.unit(start)
                break
            except Exception as error:
                self.unavailable(error)
                await self.pause(HEALTH_SECONDS)
        work = [asyncio.create_task(self.reviews()), asyncio.create_task(self.show_signs())]
        stop = asyncio.create_task(self.stopping.wait())
        try:
            # A task that ends on its own has crashed: end the process, so it restarts.
            done, _ = await asyncio.wait([*work, stop], return_when=asyncio.FIRST_COMPLETED)
            for task in done - {stop}:
                task.result()
        finally:
            for task in [*work, stop]:
                task.cancel()
            await asyncio.gather(*work, stop, return_exceptions=True)

    async def idle(self):
        """The assistant isn't configured: up and ready, with nothing to do."""
        while not self.stopping.is_set():
            self.health.publish(ready=True)
            await self.pause(HEALTH_SECONDS)


async def serve(settings, db, health):
    assistant = configure(settings)
    service = Service(db, assistant.client if assistant else None, health)
    loop = asyncio.get_running_loop()

    def stop(*_):
        health.publish(draining=True)
        loop.call_soon_threadsafe(service.stopping.set)

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    log_event(log, "process_started", role=ASSISTANT_REVIEW_ROLE)
    try:
        await (service.run() if assistant else service.idle())
    finally:
        if assistant:
            await assistant.close()


def main():
    configure_logging("api", role=ASSISTANT_REVIEW_ROLE)
    start_metrics_server()
    settings = Settings(role=ASSISTANT_REVIEW_ROLE)
    health = WorkerHealth(settings.worker_health_path, ASSISTANT_REVIEW_ROLE)
    health.publish()
    db = Database(
        settings.database_url.get_secret_value(),
        settings.pool_size,
        deployment_epoch=settings.deployment_epoch,
    )
    try:
        asyncio.run(serve(settings, db, health))
    finally:
        db.close()


if __name__ == "__main__":
    main()
