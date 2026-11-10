"""Utilisateur courant : profil et préférences de notification."""

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from clearsoc_db.models import NotificationPreferences, User
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import OrganizationAction

from ..deps import CsrfPrincipal, CurrentPrincipal, api_deps, query_whitelist, user_rate_limit
from ..schemas import StrictModel
from ..services import journal
from ..services.realtime import mutation

router = APIRouter(dependencies=[Depends(user_rate_limit), Depends(query_whitelist())])


class Me(BaseModel):
    id: str
    name: str
    email: str
    avatar: str | None


class Preferences(StrictModel):
    email: bool
    slack: bool
    criticalOnly: bool  # noqa: N815 - nom du champ JSON


# Valeurs par défaut de la table (0001) : tant que l'utilisateur n'a rien changé.
DEFAULT_PREFERENCES = Preferences(email=True, slack=False, criticalOnly=True)


@router.get("/me")
async def me(request: Request, principal: CurrentPrincipal) -> Me:
    deps = api_deps(request)
    async with tenant_session(
        deps.sessions, principal.organization_id, user_id=principal.user_id
    ) as session:
        row = (
            await session.execute(
                select(User.id, User.name, User.email, User.avatar_url).where(
                    User.id == principal.user_id
                )
            )
        ).one()
    return Me(id=str(row.id), name=row.name, email=row.email, avatar=row.avatar_url)


@router.get("/me/notification-preferences")
async def get_preferences(request: Request, principal: CurrentPrincipal) -> Preferences:
    async with tenant_session(api_deps(request).sessions, principal.organization_id) as session:
        row = (
            await session.execute(
                select(
                    NotificationPreferences.email_enabled,
                    NotificationPreferences.slack_enabled,
                    NotificationPreferences.critical_only,
                ).where(
                    NotificationPreferences.organization_id == principal.organization_id,
                    NotificationPreferences.user_id == principal.user_id,
                )
            )
        ).first()
    if row is None:
        return DEFAULT_PREFERENCES
    return Preferences(email=row[0], slack=row[1], criticalOnly=row[2])


@router.put("/me/notification-preferences")
async def put_preferences(
    body: Preferences, request: Request, principal: CsrfPrincipal
) -> Preferences:
    values = {
        "email_enabled": body.email,
        "slack_enabled": body.slack,
        "critical_only": body.criticalOnly,
    }
    async with mutation(api_deps(request), principal.organization_id) as session:
        await session.execute(
            pg_insert(NotificationPreferences)
            .values(organization_id=principal.organization_id, user_id=principal.user_id, **values)
            .on_conflict_do_update(
                index_elements=[
                    NotificationPreferences.organization_id,
                    NotificationPreferences.user_id,
                ],
                set_=values,
            )
        )
        await journal.record(
            session,
            organization_id=principal.organization_id,
            actor=journal.user_actor(principal.user_id),
            action=OrganizationAction.NOTIFICATION_PREFERENCES_UPDATED,
            metadata=body.model_dump(),
        )
    return body
