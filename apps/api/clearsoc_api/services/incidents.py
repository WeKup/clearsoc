"""Incidents : lecture (feed paginé, détail, journal) et décisions humaines (statut, playbook).

Toutes les fonctions reçoivent une session ouverte par `tenant_session(organisation)` : la
RLS limite déjà chaque requête à l'organisation, et chaque requête la filtre AUSSI
explicitement. Un identifiant public (`inc-1042`) mal formé, inconnu ou d'une autre
organisation donne le même `not_found()`.

Transitions de statut (decisions.md, 2.8 B) : une demande hors de `TRANSITIONS`, y compris
redemander le statut actuel, donne 409 sans rien écrire. Un incident résolu ne repart
jamais (D-28). La ligne est verrouillée (`FOR UPDATE`) le temps de la décision : deux
demandes simultanées sont jugées l'une après l'autre.
"""

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Text, and_, cast, delete, func, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import ColumnElement, Select

from clearsoc_db.models import (
    Incident,
    IncidentActivity,
    IncidentEntity,
    IncidentPlaybookProgress,
    IncidentTimelineEvent,
    Source,
    User,
)
from clearsoc_shared.enums import ActivityAction, ActorType, IncidentStatus

from ..errors import conflict, invalid_request, not_found
from ..schemas import iso
from . import journal
from .cursor import CursorCodec, invalid_cursor

_PUBLIC_ID = re.compile(r"inc-([1-9][0-9]{3,8})", re.ASCII)
_STEP_ID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.OPEN: frozenset(
        {IncidentStatus.ACKNOWLEDGED, IncidentStatus.ESCALATED, IncidentStatus.RESOLVED}
    ),
    IncidentStatus.ACKNOWLEDGED: frozenset({IncidentStatus.ESCALATED, IncidentStatus.RESOLVED}),
    IncidentStatus.ESCALATED: frozenset({IncidentStatus.RESOLVED}),
    IncidentStatus.RESOLVED: frozenset(),
}
STATUS_ACTION = {
    IncidentStatus.ACKNOWLEDGED: ActivityAction.ACKNOWLEDGED,
    IncidentStatus.ESCALATED: ActivityAction.ESCALATED,
    IncidentStatus.RESOLVED: ActivityAction.RESOLVED,
}
SORTS = {"-detectedAt": False, "detectedAt": True}  # tri → ascendant ?
UNKNOWN_SOURCE = {"service": "webhook", "name": "Source supprimée"}


def parse_public_id(raw: str) -> int | None:
    match = _PUBLIC_ID.fullmatch(raw)
    return int(match.group(1)) if match else None


def _micros(value: datetime) -> int:
    delta = value - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _from_micros(value: int) -> datetime:
    return _EPOCH + timedelta(microseconds=value)


# --- Feed ------------------------------------------------------------------------------------


def _trigger(column: Any) -> Any:
    return (
        select(column)
        .where(IncidentTimelineEvent.incident_id == Incident.id, IncidentTimelineEvent.is_trigger)
        .correlate(Incident)
        .scalar_subquery()
    )


def feed_select(organization_id: uuid.UUID) -> Select[Any]:
    """Colonnes d'un élément du feed (`ApiIncident`), pour toute liste d'incidents."""
    ip = (
        select(func.min(IncidentEntity.value))
        .where(
            IncidentEntity.incident_id == Incident.id,
            IncidentEntity.kind == "ip",
            IncidentEntity.role == "source",
        )
        .correlate(Incident)
        .scalar_subquery()
    )
    return (
        select(
            Incident.id,
            Incident.public_id,
            Incident.severity,
            Incident.title,
            Incident.status,
            Incident.created_at,
            Incident.cve,
            func.coalesce(Source.service, _trigger(IncidentTimelineEvent.source_service)).label(
                "source_service"
            ),
            func.coalesce(Source.name, _trigger(IncidentTimelineEvent.source_name)).label(
                "source_name"
            ),
            ip.label("ip"),
        )
        .select_from(Incident)
        .outerjoin(
            Source,
            and_(
                Source.organization_id == Incident.organization_id,
                Source.id == Incident.trigger_source_id,
            ),
        )
        .where(Incident.organization_id == organization_id)
    )


def present_feed(row: Any) -> dict[str, Any]:
    source = (
        {"service": row.source_service, "name": row.source_name}
        if row.source_service and row.source_name
        else dict(UNKNOWN_SOURCE)
    )
    item: dict[str, Any] = {
        "id": row.public_id,
        "severity": row.severity,
        "title": row.title,
        "detectedAt": iso(row.created_at),
        "source": source,
    }
    # La colonne dédiée (0011), remplie depuis le champ structuré : jamais le titre.
    if row.cve:
        item["cve"] = row.cve
    if row.ip:
        item["ip"] = row.ip
    return item


@dataclass(frozen=True)
class IncidentFilters:
    severity: tuple[str, ...] = ()
    status: tuple[str, ...] = ()
    sort: str = "-detectedAt"

    def context(self, organization_id: uuid.UUID) -> str:
        return "|".join(
            (
                "incidents",
                str(organization_id),
                self.sort,
                ",".join(sorted(set(self.severity))),
                ",".join(sorted(set(self.status))),
            )
        )

    def conditions(self) -> list[ColumnElement[bool]]:
        found: list[ColumnElement[bool]] = []
        if self.severity:
            found.append(Incident.severity.in_(self.severity))
        if self.status:
            found.append(Incident.status.in_(self.status))
        return found


def _cursor_key(raw: list[int | str]) -> tuple[datetime, uuid.UUID]:
    if len(raw) != 2 or not isinstance(raw[0], int) or not isinstance(raw[1], str):
        raise invalid_cursor()
    try:
        return _from_micros(raw[0]), uuid.UUID(raw[1])
    except (ValueError, OverflowError):
        raise invalid_cursor() from None


async def list_incidents(
    session: AsyncSession,
    codec: CursorCodec,
    organization_id: uuid.UUID,
    filters: IncidentFilters,
    *,
    limit: int,
    cursor: str | None,
) -> dict[str, Any]:
    context = filters.context(organization_id)
    ascending = SORTS[filters.sort]
    statement = feed_select(organization_id).where(*filters.conditions())
    key = tuple_(Incident.created_at, Incident.id)
    if cursor is not None:
        after = _cursor_key(codec.decode(context, cursor))
        statement = statement.where(key > tuple_(*after) if ascending else key < tuple_(*after))
    order = (Incident.created_at, Incident.id)
    statement = statement.order_by(*(c.asc() if ascending else c.desc() for c in order)).limit(
        limit + 1
    )
    rows = list(await session.execute(statement))
    total = (
        await session.execute(
            select(func.count())
            .select_from(Incident)
            .where(Incident.organization_id == organization_id, *filters.conditions())
        )
    ).scalar_one()
    page = rows[:limit]
    next_cursor = (
        codec.encode(context, [_micros(page[-1].created_at), str(page[-1].id)])
        if len(rows) > limit
        else None
    )
    return {"items": [present_feed(r) for r in page], "nextCursor": next_cursor, "total": total}


# --- Détail ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class IncidentRef:
    id: uuid.UUID
    public_id: str
    status: str
    playbook: list[dict[str, Any]]
    is_demo: bool


async def find_incident(
    session: AsyncSession, organization_id: uuid.UUID, raw_id: str, *, lock: bool = False
) -> IncidentRef:
    number = parse_public_id(raw_id)
    if number is None:
        raise not_found()
    statement = select(
        Incident.id, Incident.public_id, Incident.status, Incident.playbook_json, Incident.is_demo
    ).where(Incident.organization_id == organization_id, Incident.number == number)
    if lock:
        statement = statement.with_for_update(of=Incident)
    row = (await session.execute(statement)).first()
    if row is None:
        raise not_found()
    return IncidentRef(row.id, row.public_id, row.status, list(row.playbook_json), row.is_demo)


def _summary(raw: Any) -> dict[str, Any]:
    exposed = raw.get("exposed") or {}
    return {
        "happened": str(raw.get("happened", "")),
        "impact": str(raw.get("impact", "")),
        "exposed": {
            "heading": str(exposed.get("heading", "")),
            "lines": [str(line) for line in exposed.get("lines", [])],
        },
    }


def _playbook(raw: Sequence[Any]) -> list[dict[str, str]]:
    return [
        {
            "id": str(step["id"]),
            "title": str(step.get("title", "")),
            "description": str(step.get("description", "")),
        }
        for step in raw
        if isinstance(step, dict) and "id" in step
    ]


async def incident_detail(
    session: AsyncSession, organization_id: uuid.UUID, raw_id: str
) -> tuple[uuid.UUID, dict[str, Any]]:
    """Le détail de l'incident, et son UUID interne (pour le journal de consultation)."""
    number = parse_public_id(raw_id)
    if number is None:
        raise not_found()
    row = (
        await session.execute(
            feed_select(organization_id)
            .add_columns(
                Incident.summary_json,
                Incident.reasoning,
                Incident.playbook_json,
                Incident.text_source,
            )
            .where(Incident.number == number)
        )
    ).first()
    if row is None:
        raise not_found()
    timeline = await session.execute(
        select(
            IncidentTimelineEvent.id,
            IncidentTimelineEvent.at,
            IncidentTimelineEvent.title,
            IncidentTimelineEvent.source_service,
            IncidentTimelineEvent.source_name,
            IncidentTimelineEvent.is_trigger,
        )
        .where(
            IncidentTimelineEvent.organization_id == organization_id,
            IncidentTimelineEvent.incident_id == row.id,
        )
        .order_by(IncidentTimelineEvent.at, IncidentTimelineEvent.id)
    )
    events = []
    for event in timeline:
        item: dict[str, Any] = {
            "id": str(event.id),
            "at": iso(event.at),
            "title": event.title,
            "source": {"service": event.source_service, "name": event.source_name},
        }
        if event.is_trigger:
            item["trigger"] = True
        events.append(item)
    return row.id, {
        **present_feed(row),
        "status": row.status,
        "summary": _summary(row.summary_json),
        "timeline": events,
        "reasoning": [str(r) for r in row.reasoning],
        "playbook": _playbook(row.playbook_json),
        "textSource": row.text_source,
    }


# --- Statut ----------------------------------------------------------------------------------


async def change_status(
    session: AsyncSession,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    raw_id: str,
    target: IncidentStatus,
) -> dict[str, str]:
    incident = await find_incident(session, organization_id, raw_id, lock=True)
    current = IncidentStatus(incident.status)
    if target not in TRANSITIONS[current]:
        raise conflict("invalid_transition")
    # Le statut, et lui seul : c'est la seule colonne que l'API peut modifier (0008).
    await session.execute(
        update(Incident)
        .where(Incident.organization_id == organization_id, Incident.id == incident.id)
        .values(status=target.value)
        .execution_options(synchronize_session=False)
    )
    await journal.record(
        session,
        organization_id=organization_id,
        actor=journal.user_actor(user_id),
        action=STATUS_ACTION[target],
        incident_id=incident.id,
        metadata={"from": current.value, "to": target.value},
    )
    return {"id": incident.public_id, "status": target.value}


# --- Playbook (D-17 : partagé par l'équipe) --------------------------------------------------


def _step_ids(incident: IncidentRef) -> list[str]:
    return [step["id"] for step in _playbook(incident.playbook)]


async def _done(
    session: AsyncSession, organization_id: uuid.UUID, incident_id: uuid.UUID
) -> set[str]:
    rows = await session.execute(
        select(IncidentPlaybookProgress.step_id).where(
            IncidentPlaybookProgress.organization_id == organization_id,
            IncidentPlaybookProgress.incident_id == incident_id,
        )
    )
    return {r.step_id for r in rows}


async def playbook_progress(
    session: AsyncSession, organization_id: uuid.UUID, raw_id: str
) -> dict[str, list[str]]:
    incident = await find_incident(session, organization_id, raw_id)
    done = await _done(session, organization_id, incident.id)
    return {"done": [s for s in _step_ids(incident) if s in done]}


async def set_playbook_progress(
    session: AsyncSession,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    raw_id: str,
    requested: Sequence[str],
) -> dict[str, list[str]]:
    # Verrou : deux mises à jour simultanées du même playbook sont appliquées l'une après l'autre.
    incident = await find_incident(session, organization_id, raw_id, lock=True)
    steps = _step_ids(incident)
    wanted = set(requested)
    if not wanted <= set(steps):
        raise invalid_request("body.done")
    current = await _done(session, organization_id, incident.id)
    actor = journal.user_actor(user_id)
    for step in steps:
        if step in wanted and step not in current:
            await session.execute(
                pg_insert(IncidentPlaybookProgress)
                .values(
                    organization_id=organization_id,
                    incident_id=incident.id,
                    step_id=step,
                    checked_by=user_id,
                )
                .on_conflict_do_nothing()
            )
            await journal.record(
                session,
                organization_id=organization_id,
                actor=actor,
                action=ActivityAction.PLAYBOOK_STEP_CHECKED,
                incident_id=incident.id,
                metadata={"stepId": step},
            )
    removed = current - wanted
    # Ordre du playbook, puis les étapes qui n'y sont plus (playbook réécrit par l'Analyst).
    for step in [s for s in steps if s in removed] + sorted(removed - set(steps)):
        await session.execute(
            delete(IncidentPlaybookProgress).where(
                IncidentPlaybookProgress.organization_id == organization_id,
                IncidentPlaybookProgress.incident_id == incident.id,
                IncidentPlaybookProgress.step_id == step,
            )
        )
        await journal.record(
            session,
            organization_id=organization_id,
            actor=actor,
            action=ActivityAction.PLAYBOOK_STEP_UNCHECKED,
            incident_id=incident.id,
            metadata={"stepId": step},
        )
    return {"done": [s for s in steps if s in wanted]}


# --- Journal de l'incident -------------------------------------------------------------------

_STATUSES = {s.value for s in IncidentStatus}


def _details(action: str, metadata: dict[str, Any], action_ids: frozenset[str]) -> dict[str, str]:
    """Ce que le front peut afficher, choisi par l'API. Jamais les métadonnées internes."""
    found: dict[str, str] = {}
    if action in {a.value for a in STATUS_ACTION.values()}:
        for key in ("from", "to"):
            if metadata.get(key) in _STATUSES:
                found[key] = metadata[key]
    elif action in (
        ActivityAction.PLAYBOOK_STEP_CHECKED.value,
        ActivityAction.PLAYBOOK_STEP_UNCHECKED.value,
    ):
        step = metadata.get("stepId")
        if isinstance(step, str) and _STEP_ID.fullmatch(step):
            found["stepId"] = step
    elif action == ActivityAction.ACTION_PREPARED.value and metadata.get("actionId") in action_ids:
        found["actionId"] = metadata["actionId"]
    return found


async def incident_activity(
    session: AsyncSession,
    codec: CursorCodec,
    organization_id: uuid.UUID,
    raw_id: str,
    *,
    limit: int,
    cursor: str | None,
    action_ids: frozenset[str],
) -> dict[str, Any]:
    incident = await find_incident(session, organization_id, raw_id)
    context = f"activity|{organization_id}|{incident.id}"
    conditions = [
        IncidentActivity.organization_id == organization_id,
        IncidentActivity.incident_id == incident.id,
    ]
    statement = (
        select(
            IncidentActivity.seq,
            IncidentActivity.created_at,
            IncidentActivity.actor_type,
            IncidentActivity.actor_id,
            IncidentActivity.action,
            IncidentActivity.metadata_,
            User.name.label("user_name"),
        )
        .outerjoin(
            User,
            and_(
                IncidentActivity.actor_type == ActorType.USER.value,
                cast(User.id, Text) == IncidentActivity.actor_id,
            ),
        )
        .where(*conditions)
    )
    if cursor is not None:
        raw = codec.decode(context, cursor)
        if len(raw) != 1 or not isinstance(raw[0], int):
            raise invalid_cursor()
        statement = statement.where(IncidentActivity.seq < raw[0])
    rows = list(
        await session.execute(statement.order_by(IncidentActivity.seq.desc()).limit(limit + 1))
    )
    total = (
        await session.execute(select(func.count()).select_from(IncidentActivity).where(*conditions))
    ).scalar_one()
    page = rows[:limit]
    items = []
    for row in page:
        actor: dict[str, str] = {"type": row.actor_type}
        name = row.user_name if row.actor_type == ActorType.USER.value else row.actor_id
        if name:
            actor["name"] = name
        item: dict[str, Any] = {
            "id": str(row.seq),
            "at": iso(row.created_at),
            "actor": actor,
            "action": row.action,
        }
        details = _details(row.action, dict(row.metadata_ or {}), action_ids)
        if details:
            item["details"] = details
        items.append(item)
    next_cursor = codec.encode(context, [page[-1].seq]) if len(rows) > limit else None
    return {"items": items, "nextCursor": next_cursor, "total": total}
