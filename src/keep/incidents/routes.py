from datetime import datetime, timedelta
from typing import Literal
from uuid import uuid4
from psycopg.types.json import Jsonb
from fastapi import APIRouter, Request
from pydantic import Field, field_validator

from keep.access import authorize, assignee
from keep.alerts.state import retained, pending
from keep.alerts.routes import request_catalog
from keep.maintenance.runtime import lock_catalog, flush_inline_effects
from keep.incidents.models import (
    IncidentCreate,
    IncidentStatus,
    IncidentAssignment,
    IncidentContent,
    IncidentLinks,
    IncidentTicket,
    IncidentMove,
)
from keep.shared.display_names import (
    IncidentPage,
    IncidentRead,
    documented,
    enrich_incidents,
)
from keep.models import Command, uuid_string
from keep.shared.errors import AppError
from keep.incidents.tickets import link_allowed
from keep.shared.transactions import coordinator, command_result, revision, save_result
from keep.shared.via import current_via
from keep.serialization import wire
from keep.correlation.runtime import resolve_context, reopen_context

from keep.incidents.state import (
    get_incident as get_incident,
    tokens as tokens,
    update_tokens as update_tokens,
    activity as activity,
    alert_link_change as alert_link_change,
    link_set as link_set,
    boundary as boundary,
    lock_linked_incidents as lock_linked_incidents,
    linked_transition as linked_transition,
)

router = APIRouter(prefix="/api/tenants/{tenant_id}/incidents", tags=["incidents"])


class IncidentMoveToNew(IncidentCreate):
    """Create an incident and move alerts into it from the one that owns them (REV-90)."""

    source_id: str
    source_revision: str
    alert_ids: list[str] = Field(min_length=1, max_length=100)
    _source = field_validator("source_id")(uuid_string)
    _revision = field_validator("source_revision")(Command.revision.__func__)


def insert_incident(conn, tenant_id, body, now):
    """Insert an open manual incident with its first cycle, and return its ID."""
    incident_id, cycle_id = uuid4(), uuid4()
    conn.execute(
        "INSERT INTO incident_identities(id,tenant_id) VALUES(%s,%s)", (incident_id, tenant_id)
    )
    conn.execute(
        "INSERT INTO incidents(id,tenant_id,title,description,severity,status,origin,cycle_id,created_at,updated_at,last_activity) VALUES(%s,%s,%s,%s,%s,'open','manual',%s,%s,%s,%s)",
        (
            incident_id,
            tenant_id,
            body.title,
            body.description,
            body.severity,
            cycle_id,
            now,
            now,
            now,
        ),
    )
    conn.execute(
        "INSERT INTO incident_cycles(tenant_id,incident_id,id,opened_at) VALUES(%s,%s,%s,%s)",
        (tenant_id, incident_id, cycle_id, now),
    )
    return incident_id


def record_created(conn, tenant_id, incident_id, body, now, actor):
    conn.execute(
        "INSERT INTO incident_activity(tenant_id,incident_id,id,kind,recorded_at,actor_id,evidence) VALUES(%s,%s,%s,%s,%s,%s,%s)",
        (
            tenant_id,
            incident_id,
            uuid4(),
            "created",
            now,
            actor["id"],
            # REV-79: an approved assistant item also records via and proposal_id.
            Jsonb({**body.model_dump(exclude={"command_id"}), **(current_via() or {})}),
        ),
    )


def owned_alerts(conn, tenant_id, alert_ids, source_id):
    """Lock the alerts and require that the source incident owns every one."""
    alerts = {key: retained(conn, tenant_id, key, True) for key in sorted(alert_ids)}
    for key, row in alerts.items():
        pending(conn, tenant_id, row)
        owner = conn.execute(
            "SELECT incident_id FROM alert_active_ownership WHERE tenant_id=%s AND alert_id=%s",
            (tenant_id, key),
        ).fetchone()
        if not owner or str(owner["incident_id"]) != source_id:
            raise AppError(
                "ownership_conflict", "Selection must belong to the source incident.", 409
            )
    return alerts


def transfer(conn, tenant_id, alerts, source_id, destination_id, now, actor, catalog):
    """Move ownership of the locked alerts from one incident to another."""
    for key, row in alerts.items():
        conn.execute(
            "UPDATE incident_alert_links SET unlinked_at=%s WHERE tenant_id=%s AND incident_id=%s AND alert_id=%s",
            (now, tenant_id, source_id, key),
        )
        conn.execute(
            "INSERT INTO incident_alert_links(tenant_id,incident_id,alert_id,linked_at) VALUES(%s,%s,%s,%s) ON CONFLICT(tenant_id,incident_id,alert_id) DO UPDATE SET linked_at=EXCLUDED.linked_at,unlinked_at=NULL",
            (tenant_id, destination_id, key, now),
        )
        conn.execute(
            "UPDATE alert_active_ownership SET incident_id=%s WHERE tenant_id=%s AND alert_id=%s",
            (destination_id, tenant_id, key),
        )
        boundary(conn, tenant_id, key, now)
        alert_link_change(conn, row, now, actor["id"], "incident-move", catalog)


@router.post("", status_code=201)
def create(tenant_id: str, body: IncidentCreate, request: Request):
    catalog = request_catalog(request, tenant_id, alert_ids=body.alert_ids)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id, "edit", mutation=True)
        scope = f"{tenant_id}:{actor['id']}:incident-create"
        result, fp = command_result(conn, scope, body.command_id, body.model_dump())
        if result is not None:
            return result
        _, now = coordinator(conn, tenant_id)
        lock_catalog(conn, catalog, targets=body.alert_ids)
        incident_id = insert_incident(conn, tenant_id, body, now)
        row = get_incident(conn, tenant_id, incident_id)
        link_set(conn, tenant_id, row, body.alert_ids, now, actor["id"], catalog=catalog)
        record_created(conn, tenant_id, incident_id, body, now, actor)
        update_tokens(conn, tenant_id, incident_id)
        conn.execute(
            "UPDATE tenant_view_state SET view_generation=view_generation+1,resource_generation=resource_generation+1 WHERE tenant_id=%s",
            (tenant_id,),
        )
        flush_inline_effects(conn)
        row = get_incident(conn, tenant_id, incident_id)
        return save_result(
            conn,
            scope,
            body.command_id,
            fp,
            {"data": wire(row), "meta": {"revision": "1"}},
            201,
            resources=[(tenant_id, "incident", row["id"])],
        )


def mutate(tenant, incident_id, body, request, operation):
    prepared_targets = getattr(body, "alert_ids", ())
    if operation == "status":
        with request.app.state.db.transaction() as conn:
            authorize(conn, request, tenant, "edit", mutation=True)
            prepared_targets = [
                link["alert_id"]
                for link in conn.execute(
                    "SELECT alert_id FROM incident_alert_links WHERE tenant_id=%s AND incident_id=%s AND unlinked_at IS NULL",
                    (tenant, incident_id),
                )
            ]
    catalog = (
        request_catalog(request, tenant, alert_ids=prepared_targets)
        if operation in ("status", "link", "unlink")
        else None
    )
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant, "edit", mutation=True)
        scope = f"{tenant}:{actor['id']}:incident-{operation}"
        result, fp = command_result(
            conn, scope, body.command_id, {"target": incident_id, **body.model_dump()}
        )
        if result is not None:
            return result
        _, now = coordinator(conn, tenant)
        targets = getattr(body, "alert_ids", ())
        if operation == "status":
            targets = [
                link["alert_id"]
                for link in conn.execute(
                    "SELECT alert_id FROM incident_alert_links WHERE tenant_id=%s AND incident_id=%s AND unlinked_at IS NULL",
                    (tenant, incident_id),
                )
            ]
        lock_catalog(conn, catalog, targets=targets, incidents=[incident_id])
        row = get_incident(conn, tenant, incident_id, True)
        revision(row, body.expected_revision)
        changed = False
        evidence = body.model_dump(exclude={"command_id", "expected_revision"})
        if operation in ("link", "unlink"):
            changed = bool(
                link_set(
                    conn,
                    tenant,
                    row,
                    body.alert_ids,
                    now,
                    actor["id"],
                    unlink=operation == "unlink",
                    catalog=catalog,
                )
            )
        elif operation == "status" and row["status"] != body.status:
            ids = [
                str(link["alert_id"])
                for link in conn.execute(
                    "SELECT alert_id FROM incident_alert_links WHERE tenant_id=%s AND incident_id=%s AND unlinked_at IS NULL ORDER BY alert_id",
                    (tenant, incident_id),
                )
            ]
            alerts = {
                key: retained(conn, tenant, key, True)
                for key in ids
                if conn.execute(
                    "SELECT 1 FROM alert_identities WHERE tenant_id=%s AND id=%s AND retired_at IS NULL",
                    (tenant, key),
                ).fetchone()
            }
            for key, alert in alerts.items():
                pending(conn, tenant, alert)
            if row["status"] == "resolved":
                for key in alerts:
                    owner = conn.execute(
                        "SELECT incident_id FROM alert_active_ownership WHERE tenant_id=%s AND alert_id=%s",
                        (tenant, key),
                    ).fetchone()
                    if owner:
                        raise AppError(
                            "ownership_conflict", "A retained alert has another active owner.", 409
                        )
                reopen_context(conn, row)
                cycle = uuid4()
                conn.execute(
                    "INSERT INTO incident_cycles(tenant_id,incident_id,id,opened_at) VALUES(%s,%s,%s,%s)",
                    (tenant, incident_id, cycle, now),
                )
                conn.execute(
                    "UPDATE incidents SET cycle_id=%s,resolved_at=NULL,retention_at=NULL,last_activity=%s WHERE tenant_id=%s AND id=%s",
                    (cycle, now, tenant, incident_id),
                )
                for key in alerts:
                    conn.execute(
                        "INSERT INTO alert_active_ownership(tenant_id,alert_id,incident_id) VALUES(%s,%s,%s)",
                        (tenant, key, incident_id),
                    )
            if body.status == "resolved":
                resolve_context(conn, row, now)
                conn.execute(
                    "UPDATE incident_cycles SET resolved_at=%s,cause='manual' WHERE incident_id=%s AND id=%s",
                    (now, incident_id, row["cycle_id"]),
                )
                conn.execute(
                    "UPDATE incidents SET resolved_at=%s,retention_at=%s WHERE tenant_id=%s AND id=%s",
                    (now, now + timedelta(days=90), tenant, incident_id),
                )
                conn.execute(
                    "DELETE FROM alert_active_ownership WHERE tenant_id=%s AND incident_id=%s",
                    (tenant, incident_id),
                )
                for key in alerts:
                    boundary(conn, tenant, key, now)
            conn.execute(
                "UPDATE incidents SET status=%s WHERE tenant_id=%s AND id=%s",
                (body.status, tenant, incident_id),
            )
            if body.status == "investigating":
                conn.execute(
                    "UPDATE incident_cycles SET investigating_at=coalesce(investigating_at,%s) WHERE incident_id=%s AND id=(SELECT cycle_id FROM incidents WHERE id=%s)",
                    (now, incident_id, incident_id),
                )
            for alert in alerts.values():
                alert_link_change(conn, alert, now, actor["id"], "incident-status", catalog)
            changed = True
        elif operation == "assignment":
            assignee(conn, tenant, body.assignee_id)
            changed = (str(row["assignee_id"]) if row["assignee_id"] else None) != body.assignee_id
            if changed:
                conn.execute(
                    "UPDATE incidents SET assignee_id=%s WHERE tenant_id=%s AND id=%s",
                    (body.assignee_id, tenant, incident_id),
                )
        elif operation == "ticket":
            # REV-70: Keep stores the link only; it never calls ServiceNow.
            before = (row["ticket_url"], row["ticket_number"])
            after = (body.url, body.number)
            changed = before != after
            if changed and body.url is not None:
                servicenow = getattr(request.app.state, "servicenow", None)
                if servicenow is None:
                    raise AppError(
                        "servicenow_not_configured",
                        "ServiceNow tickets are not set up in this deployment.",
                        409,
                    )
                if not link_allowed(body.url, servicenow):
                    raise AppError(
                        "ticket_url_invalid",
                        f"Only links to {servicenow.base_url} can be saved.",
                        422,
                    )
            if changed:
                linked = body.url is not None
                conn.execute(
                    "UPDATE incidents SET ticket_url=%s,ticket_number=%s,ticket_linked_at=%s,ticket_linked_by=%s WHERE tenant_id=%s AND id=%s",
                    (
                        body.url,
                        body.number,
                        now if linked else None,
                        actor["id"] if linked else None,
                        tenant,
                        incident_id,
                    ),
                )
                evidence = {
                    "url": body.url,
                    "number": body.number,
                    "previous_url": before[0],
                    "previous_number": before[1],
                }
        elif operation == "content":
            changed = row["title"] != body.title or row["description"] != body.description
            if changed:
                conn.execute(
                    "UPDATE incidents SET title=%s,description=%s WHERE tenant_id=%s AND id=%s",
                    (body.title, body.description, tenant, incident_id),
                )
                update_tokens(conn, tenant, incident_id)
        if changed:
            # A ticket link records activity but is not incident work (REV-70).
            activity(conn, row, now, actor["id"], operation, evidence, qualifying=operation != "ticket")
        flush_inline_effects(conn)
        result = get_incident(conn, tenant, incident_id)
        return save_result(
            conn,
            scope,
            body.command_id,
            fp,
            {"data": wire(result), "meta": {"revision": str(result["revision"])}},
            resources=[(tenant, "incident", incident_id)],
        )


@router.post("/{incident_id}/status")
def status(tenant_id: str, incident_id: str, body: IncidentStatus, request: Request):
    return mutate(tenant_id, incident_id, body, request, "status")


@router.post("/{incident_id}/assignment")
def assignment(tenant_id: str, incident_id: str, body: IncidentAssignment, request: Request):
    return mutate(tenant_id, incident_id, body, request, "assignment")


@router.post("/{incident_id}/ticket")
def ticket(tenant_id: str, incident_id: str, body: IncidentTicket, request: Request):
    """Link, change or unlink the incident's ServiceNow ticket (REV-70)."""
    return mutate(tenant_id, incident_id, body, request, "ticket")


@router.patch("/{incident_id}")
def content(tenant_id: str, incident_id: str, body: IncidentContent, request: Request):
    return mutate(tenant_id, incident_id, body, request, "content")


@router.post("/{incident_id}/alerts/link")
def link(tenant_id: str, incident_id: str, body: IncidentLinks, request: Request):
    return mutate(tenant_id, incident_id, body, request, "link")


@router.post("/{incident_id}/alerts/unlink")
def unlink(tenant_id: str, incident_id: str, body: IncidentLinks, request: Request):
    return mutate(tenant_id, incident_id, body, request, "unlink")


@router.get("", responses=documented(IncidentPage))
def listing(
    tenant_id: str,
    request: Request,
    view: Literal["active", "resolved", "all"] = "active",
    q: str = "",
    limit: int = 50,
    cursor: str | None = None,
    status: Literal["open", "investigating", "resolved"] | None = None,
    severity: Literal["critical", "high", "medium", "low"] | None = None,
    assignee: str | None = None,
    origin: Literal["manual", "correlation"] | None = None,
    rule_id: str | None = None,
    alert_id: str | None = None,
    incident_id: str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    activity_from: datetime | None = None,
    activity_to: datetime | None = None,
    resolved_from: datetime | None = None,
    resolved_to: datetime | None = None,
    sort: Literal["created_at", "last_activity", "severity", "resolved_at"] = "last_activity",
    direction: Literal["asc", "desc"] = "desc",
):
    from keep.incidents.listing import list_incidents

    if not 1 <= limit <= 200 or len(q) > 256:
        raise AppError("invalid_query", "Invalid incident query.")
    terms = tokens(q)
    if q.strip() and not terms:
        raise AppError("invalid_query", "Search requires text tokens.")
    return list_incidents(
        request,
        tenant_id,
        terms=terms,
        limit=limit,
        cursor=cursor,
        view=view,
        status=status,
        severity=severity,
        assignee=assignee,
        origin=origin,
        rule_id=rule_id,
        alert_id=alert_id,
        incident_id=incident_id,
        created_from=created_from,
        created_to=created_to,
        activity_from=activity_from,
        activity_to=activity_to,
        resolved_from=resolved_from,
        resolved_to=resolved_to,
        sort=sort,
        direction=direction,
    )


@router.get("/{incident_id}", responses=documented(IncidentRead))
def detail(tenant_id: str, incident_id: str, request: Request):
    with request.app.state.db.transaction() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        authorize(conn, request, tenant_id)
        row = get_incident(conn, tenant_id, incident_id)
        from keep.identity.cleanup import visible_assignee

        row["assignee_id"], row["assignment_cleanup_pending"] = visible_assignee(
            conn, tenant_id, row["assignee_id"]
        )
        from keep.incidents.counts import linked_counts

        counts = linked_counts(conn, tenant_id, incident_id)
        (data,) = enrich_incidents(conn, tenant_id, [wire({**row, **counts})])
        return {"data": data, "meta": {"revision": str(row["revision"])}}


@router.post("/move-alerts")
def move(tenant_id: str, body: IncidentMove, request: Request):
    catalog = request_catalog(request, tenant_id, alert_ids=body.alert_ids)
    if body.source_id == body.destination_id:
        raise AppError("invalid_destination", "Choose a different destination.")
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id, "edit", mutation=True)
        scope = f"{tenant_id}:{actor['id']}:incident-move"
        result, fp = command_result(conn, scope, body.command_id, body.model_dump())
        if result is not None:
            return result
        _, now = coordinator(conn, tenant_id)
        lock_catalog(
            conn, catalog, targets=body.alert_ids, incidents=[body.source_id, body.destination_id]
        )
        rows = {
            key: get_incident(conn, tenant_id, key, True)
            for key in sorted([body.source_id, body.destination_id])
        }
        source, destination = rows[body.source_id], rows[body.destination_id]
        revision(source, body.source_revision)
        revision(destination, body.destination_revision)
        if source["status"] == "resolved" or destination["status"] == "resolved":
            raise AppError("incident_resolved", "Both incidents must be active.", 409)
        alerts = owned_alerts(conn, tenant_id, body.alert_ids, body.source_id)
        transfer(conn, tenant_id, alerts, body.source_id, body.destination_id, now, actor, catalog)
        for incident in (source, destination):
            activity(
                conn, incident, now, actor["id"], "move", body.model_dump(exclude={"command_id"})
            )
        flush_inline_effects(conn)
        return save_result(
            conn,
            scope,
            body.command_id,
            fp,
            {
                "data": {
                    "source": wire(get_incident(conn, tenant_id, body.source_id)),
                    "destination": wire(get_incident(conn, tenant_id, body.destination_id)),
                },
                "meta": {},
            },
            resources=[
                (tenant_id, "incident", body.source_id),
                (tenant_id, "incident", body.destination_id),
            ],
        )


@router.post("/move-to-new", status_code=201)
def move_to_new(tenant_id: str, body: IncidentMoveToNew, request: Request):
    catalog = request_catalog(request, tenant_id, alert_ids=body.alert_ids)
    with request.app.state.db.transaction() as conn:
        actor, _, _ = authorize(conn, request, tenant_id, "edit", mutation=True)
        scope = f"{tenant_id}:{actor['id']}:incident-move-to-new"
        result, fp = command_result(conn, scope, body.command_id, body.model_dump())
        if result is not None:
            return result
        _, now = coordinator(conn, tenant_id)
        lock_catalog(conn, catalog, targets=body.alert_ids, incidents=[body.source_id])
        source = get_incident(conn, tenant_id, body.source_id, True)
        revision(source, body.source_revision)
        if source["status"] == "resolved":
            raise AppError("incident_resolved", "The source incident must be active.", 409)
        alerts = owned_alerts(conn, tenant_id, body.alert_ids, body.source_id)
        incident_id = insert_incident(conn, tenant_id, body, now)
        transfer(conn, tenant_id, alerts, body.source_id, incident_id, now, actor, catalog)
        record_created(conn, tenant_id, incident_id, body, now, actor)
        update_tokens(conn, tenant_id, incident_id)
        # Also advances the view generation for the new incident.
        activity(
            conn,
            source,
            now,
            actor["id"],
            "move",
            {
                "source_id": body.source_id,
                "destination_id": str(incident_id),
                "source_revision": body.source_revision,
                "alert_ids": body.alert_ids,
            },
        )
        flush_inline_effects(conn)
        return save_result(
            conn,
            scope,
            body.command_id,
            fp,
            {
                "data": {
                    "source": wire(get_incident(conn, tenant_id, body.source_id)),
                    "destination": wire(get_incident(conn, tenant_id, incident_id)),
                },
                "meta": {},
            },
            201,
            resources=[
                (tenant_id, "incident", body.source_id),
                (tenant_id, "incident", incident_id),
            ],
        )
