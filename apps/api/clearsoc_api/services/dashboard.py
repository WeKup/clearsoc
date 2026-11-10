"""Tableau de bord : widget « Pendant que tu dormais » (D-6) et 4 métriques brutes (D-7).

Tout est calculé en SQL, pour l'organisation de la session seulement (RLS + filtre
explicite), à l'heure de l'application (`now`, passé en paramètre).

Nuit (D-6) : la dernière nuit ÉCOULÉE, de 23h à 8h dans le fuseau de l'utilisateur. Avant
8h, c'est donc la nuit précédente : le résumé du matin reste stable toute la journée.
`critical` / `warning` = incidents détectés (créés) dans la fenêtre, quel que soit leur
statut actuel. `safeSources` = sources actives, en ligne ou en synchro, sans incident
critique ni warning déclenché par elles pendant la fenêtre.

Métriques, depuis le journal `incident_activity` :
- incidents actifs = non résolus ; l'écart avec hier compte ceux qui étaient actifs il y a
  24 h (créés avant, et sans ligne `resolved` avant) ;
- temps de réponse moyen = délai entre la ligne `created` et la PREMIÈRE ligne
  `acknowledged` d'un incident, sur les incidents créés dans les 7 derniers jours, comparé
  aux 7 jours précédents ;
- sources connectées / total ; date du dernier incident critique.
"""

import uuid
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import and_, case, exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import Incident, IncidentActivity, Source, User
from clearsoc_shared.enums import ActivityAction, IncidentStatus, Severity, SourceStatus

from ..schemas import iso
from .incidents import feed_select, present_feed

NIGHT_START = time(23)
NIGHT_END = time(8)
NIGHT_PERIOD = "23h → 8h"
DEFAULT_TIMEZONE = "Europe/Paris"
NIGHT_INCIDENTS = 20
ALERTING = (Severity.CRITICAL.value, Severity.WARNING.value)
CONNECTED = (SourceStatus.ONLINE.value, SourceStatus.SYNCING.value)


def _zone(name: str | None) -> tuple[str, ZoneInfo]:
    try:
        return name or DEFAULT_TIMEZONE, ZoneInfo(name or DEFAULT_TIMEZONE)
    except (ZoneInfoNotFoundError, ValueError):
        return DEFAULT_TIMEZONE, ZoneInfo(DEFAULT_TIMEZONE)


def last_night(now: datetime, zone: ZoneInfo) -> tuple[datetime, datetime]:
    """Début et fin (UTC) de la dernière nuit écoulée dans ce fuseau."""
    local = now.astimezone(zone)
    end_day: date = local.date() if local.time() >= NIGHT_END else local.date() - timedelta(1)
    end = datetime.combine(end_day, NIGHT_END, zone)
    start = datetime.combine(end_day - timedelta(1), NIGHT_START, zone)
    return start.astimezone(UTC), end.astimezone(UTC)


async def _night(
    session: AsyncSession, org: uuid.UUID, start: datetime, end: datetime
) -> dict[str, Any]:
    in_window = and_(
        Incident.organization_id == org,
        Incident.created_at >= start,
        Incident.created_at < end,
        Incident.severity.in_(ALERTING),
    )
    grouped = await session.execute(
        select(Incident.severity, func.count()).where(in_window).group_by(Incident.severity)
    )
    counts: dict[str, int] = {row[0]: row[1] for row in grouped}
    critical_first = case((Incident.severity == Severity.CRITICAL.value, 0), else_=1)
    rows = await session.execute(
        feed_select(org)
        .where(in_window)
        .order_by(critical_first, Incident.created_at.desc(), Incident.id)
        .limit(NIGHT_INCIDENTS)
    )
    alerting_source = exists().where(
        Incident.organization_id == org,
        Incident.trigger_source_id == Source.id,
        Incident.created_at >= start,
        Incident.created_at < end,
        Incident.severity.in_(ALERTING),
    )
    safe = (
        await session.execute(
            select(func.count())
            .select_from(Source)
            .where(
                Source.organization_id == org,
                Source.enabled.is_(True),
                Source.status.in_(CONNECTED),
                ~alerting_source,
            )
        )
    ).scalar_one()
    return {
        "critical": counts.get(Severity.CRITICAL.value, 0),
        "warning": counts.get(Severity.WARNING.value, 0),
        "safeSources": safe,
        "incidents": [present_feed(r) for r in rows],
    }


def _first(action: ActivityAction) -> Any:
    """Heure de la première ligne `action` du journal de chaque incident."""
    return (
        select(func.min(IncidentActivity.created_at))
        .where(
            IncidentActivity.organization_id == Incident.organization_id,
            IncidentActivity.incident_id == Incident.id,
            IncidentActivity.action == action.value,
        )
        .correlate(Incident)
        .scalar_subquery()
    )


async def _average_response(
    session: AsyncSession, org: uuid.UUID, since: datetime, until: datetime
) -> float | None:
    created = _first(ActivityAction.CREATED)
    acknowledged = _first(ActivityAction.ACKNOWLEDGED)
    delay = func.extract("epoch", acknowledged - created) / 60
    value = (
        await session.execute(
            select(func.avg(delay)).where(
                Incident.organization_id == org,
                created >= since,
                created < until,
                acknowledged.is_not(None),
            )
        )
    ).scalar_one()
    return float(value) if value is not None else None


async def _metrics(session: AsyncSession, org: uuid.UUID, now: datetime) -> dict[str, Any]:
    yesterday = now - timedelta(hours=24)
    resolved_by = (
        select(func.min(IncidentActivity.created_at))
        .where(
            IncidentActivity.organization_id == Incident.organization_id,
            IncidentActivity.incident_id == Incident.id,
            IncidentActivity.action == ActivityAction.RESOLVED.value,
        )
        .correlate(Incident)
        .scalar_subquery()
    )
    active, active_yesterday, last_critical = (
        await session.execute(
            select(
                func.count().filter(Incident.status != IncidentStatus.RESOLVED.value),
                func.count().filter(
                    Incident.created_at <= yesterday,
                    func.coalesce(resolved_by > yesterday, True),
                ),
                func.max(Incident.created_at).filter(Incident.severity == Severity.CRITICAL.value),
            ).where(Incident.organization_id == org, Incident.created_at <= now)
        )
    ).one()
    week = timedelta(days=7)
    current = await _average_response(session, org, now - week, now)
    previous = await _average_response(session, org, now - 2 * week, now - week)
    delta = (
        round((current - previous) / previous * 100) if current is not None and previous else None
    )
    connected, total = (
        await session.execute(
            select(
                func.count().filter(Source.status.in_(CONNECTED)),
                func.count(),
            ).where(Source.organization_id == org, Source.enabled.is_(True))
        )
    ).one()
    return {
        "activeIncidents": {"value": active, "deltaVsYesterday": active - active_yesterday},
        "avgResponseMinutes": {
            "value": round(current) if current is not None else None,
            "deltaPctVsWeek": delta,
        },
        "sources": {"connected": connected, "total": total},
        "lastCritical": {"at": iso(last_critical) if last_critical else None},
    }


async def dashboard(
    session: AsyncSession, org: uuid.UUID, user_id: uuid.UUID, now: datetime
) -> dict[str, Any]:
    timezone = (
        await session.execute(select(User.timezone).where(User.id == user_id))
    ).scalar_one_or_none()
    name, zone = _zone(timezone)
    start, end = last_night(now, zone)
    night = await _night(session, org, start, end)
    return {
        "night": {
            "start": iso(start),
            "end": iso(end),
            "period": NIGHT_PERIOD,
            "timezone": name,
            **night,
        },
        "metrics": await _metrics(session, org, now),
    }
