"""Tableau de bord : widget « Pendant que tu dormais » (D-6) et 4 métriques brutes (D-7).

Tout est calculé en SQL, pour l'organisation de la session seulement (RLS + filtre
explicite), à l'heure de l'application (`now`, passé en paramètre).

Nuit (D-6) : la dernière nuit ÉCOULÉE, de 23h à 8h dans le fuseau de l'utilisateur. Avant
8h, c'est donc la nuit précédente : le résumé du matin reste stable toute la journée.
`critical` / `warning` = incidents dont l'événement (`first_seen`) OU la réception
(`created_at`) tombe dans la fenêtre, comptés une seule fois, quel que soit leur statut actuel :
un rejeu ou un rattrapage d'historique compte à la date des faits, et un expéditeur ne peut pas
cacher un incident en le datant dans le passé (son heure est de plus ramenée à la réception
quand elle est dans le futur, `clearsoc_connectors.ingest.clamp_future`). `safeSources` =
sources actives, en ligne ou en synchro, sans incident critique ni warning déclenché par elles
pendant la fenêtre.

Métriques, depuis le journal `incident_activity`, en UNE requête SQL (2.8 C) :
- un incident est actif à l'instant t s'il a une ligne `created` à t ou avant, et aucune
  ligne `resolved` à t ou avant ; l'écart compare maintenant et il y a 24 h ;
- temps de réponse moyen = de la ligne `created` à la PREMIÈRE décision d'un utilisateur
  (`acknowledged`, `escalated` ou `resolved`), pour les incidents créés dans les 7 derniers
  jours, comparé aux 7 jours précédents (écart en %) ;
- seules ces quatre actions sont lues : `viewed`, les actions préparées et les lignes des
  agents (texte généré…) ne comptent jamais ;
- sources connectées / total, date du dernier incident critique (table des incidents).
"""

import uuid
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import ColumnElement, and_, case, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import Incident, IncidentActivity, Source, User
from clearsoc_shared.enums import ActivityAction, ActorType, Severity, SourceStatus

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


def _in_night(start: datetime, end: datetime) -> ColumnElement[bool]:
    """Un incident est de la nuit si l'événement OU la réception y tombe (une seule fois).

    L'heure de l'événement (`first_seen`) vient de l'expéditeur : seule, elle permettrait de
    cacher un incident du briefing en le datant dans le passé. La réception (`created_at`) est
    celle de ClearSOC. Un rejeu ou un rattrapage d'historique compte à la date des faits.
    """
    return or_(
        and_(Incident.first_seen >= start, Incident.first_seen < end),
        and_(Incident.created_at >= start, Incident.created_at < end),
    )


async def _night(
    session: AsyncSession, org: uuid.UUID, start: datetime, end: datetime
) -> dict[str, Any]:
    in_window = and_(
        Incident.organization_id == org,
        _in_night(start, end),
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
        _in_night(start, end),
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


# Les seules actions lues par les métriques (jamais `viewed`).
RESPONSES = (
    ActivityAction.ACKNOWLEDGED.value,
    ActivityAction.ESCALATED.value,
    ActivityAction.RESOLVED.value,
)
COUNTED = (ActivityAction.CREATED.value, *RESPONSES)


def _journal_firsts(org: uuid.UUID) -> Any:
    """Par incident : création, première résolution, première réponse d'un utilisateur."""
    at = IncidentActivity.created_at
    action = IncidentActivity.action
    return (
        select(
            IncidentActivity.incident_id,
            func.min(at).filter(action == ActivityAction.CREATED.value).label("created"),
            func.min(at).filter(action == ActivityAction.RESOLVED.value).label("resolved"),
            func.min(at)
            .filter(action.in_(RESPONSES), IncidentActivity.actor_type == ActorType.USER.value)
            .label("responded"),
        )
        .where(IncidentActivity.organization_id == org, action.in_(COUNTED))
        .group_by(IncidentActivity.incident_id)
        .subquery("firsts")
    )


def _pct(current: float | None, previous: float | None) -> int | None:
    if current is None or not previous:
        return None
    return round((current - previous) / previous * 100)


async def _metrics(session: AsyncSession, org: uuid.UUID, now: datetime) -> dict[str, Any]:
    firsts = _journal_firsts(org)
    yesterday = now - timedelta(hours=24)
    week = timedelta(days=7)

    def active_at(t: datetime) -> Any:
        return and_(firsts.c.created <= t, or_(firsts.c.resolved.is_(None), firsts.c.resolved > t))

    delay = func.extract("epoch", firsts.c.responded - firsts.c.created) / 60

    def average(since: datetime, until: datetime) -> Any:
        return func.avg(delay).filter(
            firsts.c.created >= since,
            firsts.c.created < until,
            firsts.c.responded.is_not(None),
            firsts.c.responded <= now,
        )

    active, active_yesterday, current, previous = (
        await session.execute(
            select(
                func.count().filter(active_at(now)),
                func.count().filter(active_at(yesterday)),
                average(now - week, now),
                average(now - 2 * week, now - week),
            ).select_from(firsts)
        )
    ).one()
    current = float(current) if current is not None else None
    previous = float(previous) if previous is not None else None
    last_critical = (
        await session.execute(
            select(func.max(Incident.created_at)).where(
                Incident.organization_id == org,
                Incident.severity == Severity.CRITICAL.value,
                Incident.created_at <= now,
            )
        )
    ).scalar_one()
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
            "deltaPctVsWeek": _pct(current, previous),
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
