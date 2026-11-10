"""Utilisateur courant : profil."""

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select

from clearsoc_db.models import User
from clearsoc_db.tenancy import tenant_session

from ..deps import CurrentPrincipal, api_deps, query_whitelist, user_rate_limit

router = APIRouter(dependencies=[Depends(user_rate_limit), Depends(query_whitelist())])


class Me(BaseModel):
    id: str
    name: str
    email: str
    avatar: str | None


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
