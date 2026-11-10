"""Tableau de bord (widget de nuit et métriques) et flux temps réel."""

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from clearsoc_db.tenancy import tenant_session

from ..deps import CurrentPrincipal, api_deps, query_whitelist, user_rate_limit
from ..errors import ApiError
from ..services import sse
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
async def stream(request: Request, principal: CurrentPrincipal) -> StreamingResponse:
    """Flux SSE de l'organisation de la SESSION (voir services/sse.py).

    Aucun paramètre (liste blanche vide : `?organization_id=` donne 422). La place parmi les
    connexions de l'utilisateur est prise avant d'ouvrir le flux : au-delà de la limite,
    429 `too_many_streams`, en JSON, sans flux.
    """
    deps = api_deps(request)
    connection = uuid.uuid4().hex
    if not await sse.take_slot(deps, principal.user_id, connection):
        raise ApiError(429, "too_many_streams")
    return StreamingResponse(
        sse.events(deps, principal, connection, request.headers.get("last-event-id")),
        media_type="text/event-stream",
        # Pas de mise en tampon par un proxy (nginx) : chaque événement part tout de suite.
        headers={"X-Accel-Buffering": "no"},
    )
