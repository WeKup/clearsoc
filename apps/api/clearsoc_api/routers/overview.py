"""Lectures transverses : équipe (lecture seule en Phase 1), carte des attaques, recherche.

Recherche : la saisie est bornée (1 à 100 caractères imprimables) et cherchée comme texte
LITTÉRAL, par une requête paramétrée. Les jokers de LIKE (`%`, `_`) et le caractère
d'échappement sont échappés : `%` cherche un « % », il ne renvoie pas tout. La RLS et un
filtre explicite limitent les résultats à l'organisation de la session.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import or_, select

from clearsoc_db.models import Attack, Incident, Membership, Source, User
from clearsoc_db.tenancy import tenant_session

from ..deps import CurrentPrincipal, api_deps, query_whitelist, user_rate_limit
from ..schemas import SearchQuery, iso
from ..services.incidents import feed_select, present_feed
from .sources import SOURCE_COLUMNS, present_source

router = APIRouter(dependencies=[Depends(user_rate_limit)])

PERIODS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
MAX_ATTACKS = 500
MAX_RESULTS = 10
LIKE_ESCAPE = "\\"


def like_pattern(term: str) -> str:
    """« contient `term` », en texte littéral (échappement de `\\`, `%` et `_`)."""
    for special in (LIKE_ESCAPE, "%", "_"):
        term = term.replace(special, LIKE_ESCAPE + special)
    return f"%{term}%"


@router.get("/team", dependencies=[Depends(query_whitelist())])
async def team(request: Request, principal: CurrentPrincipal) -> dict[str, Any]:
    async with tenant_session(api_deps(request).sessions, principal.organization_id) as session:
        rows = await session.execute(
            select(User.id, User.name, User.email, User.avatar_url, Membership.role)
            .join(Membership, Membership.user_id == User.id)
            .where(Membership.organization_id == principal.organization_id)
            .order_by(Membership.created_at, User.id)
        )
        return {
            "items": [
                {
                    "id": str(r.id),
                    "name": r.name,
                    "email": r.email,
                    "avatar": r.avatar_url,
                    "role": r.role,
                }
                for r in rows
            ]
        }


@router.get(
    "/attacks",
    dependencies=[Depends(query_whitelist("period", repeatable=("type", "severity")))],
)
async def attacks(
    request: Request,
    principal: CurrentPrincipal,
    period: Literal["24h", "7d", "30d"] = "24h",
    type: Annotated[
        list[Literal["brute-force", "scan", "ddos", "api-abuse"]], Query(max_length=4)
    ] = [],  # noqa: B006
    severity: Annotated[list[Literal["critical", "warning"]], Query(max_length=2)] = [],  # noqa: B006
) -> dict[str, Any]:
    deps = api_deps(request)
    now = datetime.fromtimestamp(deps.clock(), UTC)
    conditions = [
        Attack.organization_id == principal.organization_id,
        Attack.at > now - PERIODS[period],
        Attack.at <= now,
    ]
    if type:
        conditions.append(Attack.attack_type.in_(type))
    if severity:
        conditions.append(Attack.severity.in_(severity))
    async with tenant_session(deps.sessions, principal.organization_id) as session:
        rows = await session.execute(
            select(Attack)
            .where(*conditions)
            .order_by(Attack.at.desc(), Attack.id)
            .limit(MAX_ATTACKS)
        )
        items = [
            {
                "id": str(a.id),
                "ip": str(a.ip),
                "country": {"name": a.country_name, "code": a.country_code},
                "origin": [a.origin_lon, a.origin_lat],
                "target": {
                    "name": a.target_name,
                    # Source sans région (GitHub, webhook réel) : pas de position de cible.
                    "coords": None if a.target_lon is None else [a.target_lon, a.target_lat],
                },
                "type": a.attack_type,
                "label": a.label,
                "severity": a.severity,
                "at": iso(a.at),
            }
            for a in rows.scalars()
        ]
    return {"items": items, "now": iso(now)}


@router.get("/search", dependencies=[Depends(query_whitelist("q"))])
async def search(
    request: Request, principal: CurrentPrincipal, q: Annotated[SearchQuery, Query()]
) -> dict[str, Any]:
    pattern = like_pattern(q)
    org = principal.organization_id
    async with tenant_session(api_deps(request).sessions, org) as session:
        incidents = await session.execute(
            feed_select(org)
            .where(
                or_(
                    Incident.title.ilike(pattern, escape=LIKE_ESCAPE),
                    Incident.public_id.ilike(pattern, escape=LIKE_ESCAPE),
                )
            )
            .order_by(Incident.created_at.desc(), Incident.id)
            .limit(MAX_RESULTS)
        )
        sources = await session.execute(
            select(*SOURCE_COLUMNS)
            .where(
                Source.organization_id == org,
                Source.enabled.is_(True),
                or_(
                    Source.name.ilike(pattern, escape=LIKE_ESCAPE),
                    Source.account.ilike(pattern, escape=LIKE_ESCAPE),
                ),
            )
            .order_by(Source.name, Source.id)
            .limit(MAX_RESULTS)
        )
        return {
            "incidents": [present_feed(r) for r in incidents],
            "sources": [present_source(r) for r in sources],
        }
