"""Tableau de bord (widget de nuit et métriques) et flux temps réel."""

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request

from clearsoc_db.tenancy import tenant_session

from ..deps import CurrentPrincipal, api_deps, query_whitelist, user_rate_limit
from ..errors import ApiError
from ..services.dashboard import dashboard

router = APIRouter(dependencies=[Depends(user_rate_limit), Depends(query_whitelist())])


@router.get("/dashboard")
async def get_dashboard(request: Request, principal: CurrentPrincipal) -> dict[str, Any]:
    deps = api_deps(request)
    now = datetime.fromtimestamp(deps.clock(), UTC)
    async with tenant_session(
        deps.sessions, principal.organization_id, user_id=principal.user_id
    ) as session:
        return await dashboard(session, principal.organization_id, principal.user_id, now)


@router.get("/stream")
async def stream(principal: CurrentPrincipal) -> Any:
    # Flux SSE : partie C de l'étape 2.8. La route existe déjà, authentifiée (401 sans
    # cookie), pour que la liste des routes soit celle de la spec.
    raise ApiError(503, "unavailable")
