"""Chats, messages and proposals in PostgreSQL (REV-79, REV-84; assistant 5 and 9).

Every function runs inside a unit the caller opened with ``authorize``, so row-level
security already limits rows to the tenant. Chats belong to one user: every query
here also filters by the chat's ``principal_id``. A chat whose last activity
(``updated_at``) is more than 30 days old is hidden at read time, whether or not the
operating team has deleted it yet (SC 19). Keep deletes a chat only when its user does
(``delete_chat``); the team's retention role deletes the old ones.
"""

from __future__ import annotations

from uuid import uuid4

from psycopg.types.json import Jsonb

from keep.serialization import wire
from keep.shared.errors import AppError

WINDOW = "30 days"
LIST_LIMIT = 50
PROPOSAL_MINUTES = 60
NEW_CHAT = "New chat"
TITLE_LENGTH = 60

CHAT_NOT_FOUND = ("not_found", "Chat unavailable.", 404)
CHANGE_RUNNING = (
    "assistant_change_running",
    "A change from this chat is still being applied. Delete the chat when it has finished.",
    409,
)
PROPOSAL_NOT_FOUND = ("not_found", "Proposal unavailable.", 404)


def now(conn):
    return conn.execute("SELECT clock_timestamp() AS now").fetchone()["now"]


def chat(conn, tenant, principal, chat_id, *, lock=False):
    row = conn.execute(
        "SELECT * FROM assistant_chats WHERE tenant_id=%s AND id=%s AND principal_id=%s"
        f" AND updated_at>clock_timestamp()-interval '{WINDOW}'" + (" FOR UPDATE" if lock else ""),
        (tenant, chat_id, principal),
    ).fetchone()
    if row is None:
        raise AppError(*CHAT_NOT_FOUND)
    return row


def chats(conn, tenant, principal):
    return conn.execute(
        f"""SELECT c.*,
          (SELECT count(*) FROM assistant_proposals p, jsonb_array_elements(p.items->'items') i
            WHERE p.tenant_id=c.tenant_id AND p.chat_id=c.id
            AND i->'result'->>'outcome'='applied') AS applied_items,
          (SELECT count(*) FROM assistant_proposals p WHERE p.tenant_id=c.tenant_id
            AND p.chat_id=c.id AND p.state='pending' AND p.expires_at>clock_timestamp())
            AS pending_proposals
        FROM assistant_chats c WHERE c.tenant_id=%s AND c.principal_id=%s
        AND c.updated_at>clock_timestamp()-interval '{WINDOW}'
        ORDER BY c.updated_at DESC,c.id DESC LIMIT {LIST_LIMIT}""",
        (tenant, principal),
    ).fetchall()


def create_chat(conn, tenant, principal):
    return conn.execute(
        """INSERT INTO assistant_chats(id,tenant_id,principal_id,title,created_at,updated_at)
        VALUES(%s,%s,%s,%s,clock_timestamp(),clock_timestamp()) RETURNING *""",
        (uuid4(), tenant, principal, NEW_CHAT),
    ).fetchone()


def rename_chat(conn, tenant, principal, chat_id, title):
    """Name a chat. Not activity: ``updated_at`` orders the list, ends the 30 days and
    times the review."""
    chat(conn, tenant, principal, chat_id, lock=True)
    conn.execute(
        "UPDATE assistant_chats SET title=%s WHERE tenant_id=%s AND id=%s",
        (title, tenant, chat_id),
    )


def name_chat(conn, tenant, principal, chat_id, given, title):
    """Put the assistant's name in place of ``given``, the first message; whether it did.
    A chat its user renamed or deleted meanwhile is left alone. Not activity either."""
    return bool(
        conn.execute(
            "UPDATE assistant_chats SET title=%s WHERE tenant_id=%s AND id=%s"
            " AND principal_id=%s AND title=%s",
            (title, tenant, chat_id, principal, given),
        ).rowcount
    )


def delete_chat(conn, tenant, principal, chat_id):
    """Delete a chat with its messages, proposals and review mark, which cascade.

    Locked in the order of a turn: the chat, then its proposals. An approve locks only its
    proposal, so one that came first is waited for and refuses the delete, because it still
    stores its results there; one that comes later finds no proposal.
    """
    chat(conn, tenant, principal, chat_id, lock=True)
    states = conn.execute(
        "SELECT state FROM assistant_proposals WHERE tenant_id=%s AND chat_id=%s"
        " ORDER BY id FOR UPDATE",
        (tenant, chat_id),
    ).fetchall()
    if any(row["state"] == "approving" for row in states):
        raise AppError(*CHANGE_RUNNING)
    conn.execute(
        "DELETE FROM assistant_chats WHERE tenant_id=%s AND id=%s AND principal_id=%s",
        (tenant, chat_id, principal),
    )


def touch(conn, tenant, chat_id, title=None):
    conn.execute(
        "UPDATE assistant_chats SET updated_at=greatest(updated_at,clock_timestamp()),"
        "title=coalesce(%s,title) WHERE tenant_id=%s AND id=%s",
        (title, tenant, chat_id),
    )


def title_from(text):
    line = " ".join(text.split())
    return line if len(line) <= TITLE_LENGTH else line[: TITLE_LENGTH - 1].rstrip() + "…"


def messages(conn, tenant, chat_id, *, last=None, replaced=False):
    """The chat's messages, oldest first. Attempts that Try again replaced are left out:
    only the review service reads them (``replaced=True``; assistant 4)."""
    where = "FROM assistant_messages WHERE tenant_id=%s AND chat_id=%s"
    if not replaced:
        where += " AND body->>'replaced_by' IS NULL"
    if last is None:
        return conn.execute(f"SELECT * {where} ORDER BY seq", (tenant, chat_id)).fetchall()
    rows = conn.execute(
        f"SELECT * {where} ORDER BY seq DESC LIMIT %s", (tenant, chat_id, last)
    ).fetchall()
    return rows[::-1]


def mark_replaced(conn, tenant, chat_id, message_ids, by):
    """Hide a failed attempt behind the message that replaced it. The caller holds the chat
    row lock, then the user's memory lock: Clear everything rewrites replies under it."""
    conn.execute(
        "UPDATE assistant_messages SET body=body||jsonb_build_object('replaced_by',%s::text)"
        " WHERE tenant_id=%s AND chat_id=%s AND id=ANY(%s::uuid[])",
        (str(by), tenant, chat_id, message_ids),
    )


def replies_with_buttons(conn, tenant, chat_id):
    """Every reply of the chat that offered a message to send, however long ago."""
    return conn.execute(
        "SELECT seq,role,body FROM assistant_messages WHERE tenant_id=%s AND chat_id=%s"
        """ AND body @> '{"blocks":[{"kind":"actions","items":[{"kind":"reply"}]}]}'"""
        " ORDER BY seq",
        (tenant, chat_id),
    ).fetchall()


def message(conn, tenant, chat_id, message_id):
    return conn.execute(
        "SELECT * FROM assistant_messages WHERE tenant_id=%s AND chat_id=%s AND id=%s",
        (tenant, chat_id, message_id),
    ).fetchone()


def owned_message(conn, tenant, principal, message_id):
    """A message in one of the caller's chats that is still visible, else 404."""
    row = conn.execute(
        f"""SELECT m.id,m.chat_id FROM assistant_messages m JOIN assistant_chats c
          ON c.tenant_id=m.tenant_id AND c.id=m.chat_id
        WHERE m.tenant_id=%s AND m.id=%s AND c.principal_id=%s
        AND c.updated_at>clock_timestamp()-interval '{WINDOW}'""",
        (tenant, message_id, principal),
    ).fetchone()
    if row is None:
        raise AppError("not_found", "Message unavailable.", 404)
    return row


def insert_message(conn, tenant, chat_id, role, body, command_id=None):
    """Append a message; the caller holds the chat row lock, which orders ``seq``."""
    seq = conn.execute(
        "SELECT coalesce(max(seq)+1,0) AS seq FROM assistant_messages WHERE tenant_id=%s"
        " AND chat_id=%s",
        (tenant, chat_id),
    ).fetchone()["seq"]
    return conn.execute(
        """INSERT INTO assistant_messages(id,tenant_id,chat_id,seq,role,body,command_id,created_at)
        VALUES(%s,%s,%s,%s,%s,%s,%s,clock_timestamp()) RETURNING *""",
        (uuid4(), tenant, chat_id, seq, role, Jsonb(wire(body)), command_id),
    ).fetchone()


def update_body(conn, tenant, chat_id, message_id, body):
    conn.execute(
        "UPDATE assistant_messages SET body=%s WHERE tenant_id=%s AND chat_id=%s AND id=%s",
        (Jsonb(wire(body)), tenant, chat_id, message_id),
    )


def proposals(conn, tenant, chat_id):
    return conn.execute(
        "SELECT * FROM assistant_proposals WHERE tenant_id=%s AND chat_id=%s"
        " ORDER BY created_at,id",
        (tenant, chat_id),
    ).fetchall()


def proposal(conn, tenant, principal, proposal_id, *, lock=False):
    """The caller's proposal in a chat that is still visible, else 404."""
    row = conn.execute(
        f"""SELECT p.* FROM assistant_proposals p JOIN assistant_chats c
          ON c.tenant_id=p.tenant_id AND c.id=p.chat_id
        WHERE p.tenant_id=%s AND p.id=%s AND p.principal_id=%s AND c.principal_id=%s
        AND c.updated_at>clock_timestamp()-interval '{WINDOW}'"""
        + (" FOR UPDATE OF p" if lock else ""),
        (tenant, proposal_id, principal, principal),
    ).fetchone()
    if row is None:
        raise AppError(*PROPOSAL_NOT_FOUND)
    return row


def insert_proposal(conn, tenant, chat_id, message_id, principal, title, document):
    return conn.execute(
        f"""INSERT INTO assistant_proposals(id,tenant_id,chat_id,message_id,principal_id,state,
          title,items,created_at,expires_at)
        VALUES(%s,%s,%s,%s,%s,'pending',%s,%s,clock_timestamp(),
          clock_timestamp()+interval '{PROPOSAL_MINUTES} minutes') RETURNING *""",
        (uuid4(), tenant, chat_id, message_id, principal, title, Jsonb(wire(document))),
    ).fetchone()


def cancel_waiting(conn, tenant, chat_id, reason, *, proposal_id=None):
    """Cancel the chat's waiting proposals (or one of them); the cancelled rows, oldest
    first. ``reason`` is ``message`` (the user wrote again) or ``newer_change`` (a newer
    waiting proposal replaces them), REV-81, assistant 6. The caller holds the chat row
    lock.

    Only ``pending`` proposals before their expiry: an approval or an Undo under way
    (``approving``) runs on, and an expired one stays expired. Under READ COMMITTED an
    approve that moved a row to ``approving`` first is re-checked here and left alone.
    """
    if reason not in ("message", "newer_change"):
        raise ValueError(f"unknown cancel reason {reason!r}")
    sql = """UPDATE assistant_proposals SET state='cancelled',
          decided_at=clock_timestamp(),
          items=items||jsonb_build_object('cancelled_by',%s::text)
        WHERE tenant_id=%s AND chat_id=%s AND state='pending'
        AND expires_at>clock_timestamp()"""
    params = [reason, tenant, chat_id]
    if proposal_id is not None:
        sql += " AND id=%s"
        params.append(proposal_id)
    rows = conn.execute(sql + " RETURNING *", params).fetchall()
    return sorted(rows, key=lambda row: (row["created_at"], str(row["id"])))


def later_user_message(conn, tenant, chat_id, seq):
    """Whether the user wrote again in the chat after the message at ``seq``."""
    if seq is None:
        return False
    return conn.execute(
        "SELECT EXISTS(SELECT 1 FROM assistant_messages WHERE tenant_id=%s AND chat_id=%s"
        " AND role='user' AND seq>%s) AS later",
        (tenant, chat_id, seq),
    ).fetchone()["later"]


def update_proposal(conn, tenant, proposal_id, *, state=None, document=None, decided=False):
    return conn.execute(
        """UPDATE assistant_proposals SET state=coalesce(%s,state),items=coalesce(%s,items),
          decided_at=CASE WHEN %s THEN coalesce(decided_at,clock_timestamp()) ELSE decided_at END
        WHERE tenant_id=%s AND id=%s RETURNING *""",
        (
            state,
            Jsonb(wire(document)) if document is not None else None,
            decided,
            tenant,
            proposal_id,
        ),
    ).fetchone()


def record_result(conn, tenant, proposal_id, index, result):
    """Store one item's result as soon as it finishes (assistant 6)."""
    conn.execute(
        "UPDATE assistant_proposals SET items=jsonb_set(items,%s,%s) WHERE tenant_id=%s AND id=%s",
        (["items", str(index), "result"], Jsonb(wire(result)), tenant, proposal_id),
    )
