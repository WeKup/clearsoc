"""Incidents : feed paginé, détail, décisions (statut, playbook), journal, actions préparées.

L'organisation vient toujours du jeton (`principal.organization_id`). Toute mutation passe
par `CsrfPrincipal` et `realtime.mutation` : sa ligne de journal est écrite dans sa propre
transaction, et sa notification temps réel ne part qu'après la validation. La consultation
d'un incident est journalisée au mieux (`views.record_view`).
"""

from typing import Annotated, Any, Literal, get_args

from fastapi import APIRouter, Body, Depends, Path, Query, Request
from pydantic import Field, StringConstraints

from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.enums import IncidentStatus, Severity

from ..deps import CsrfPrincipal, CurrentPrincipal, api_deps, query_whitelist, user_rate_limit
from ..schemas import StrictModel
from ..services import views
from ..services.actions import ACTION_IDS, PrepareActionRequest, prepare_action
from ..services.incidents import (
    IncidentFilters,
    change_status,
    incident_activity,
    incident_detail,
    list_incidents,
    playbook_progress,
    set_playbook_progress,
)
from ..services.realtime import mutation

router = APIRouter(prefix="/incidents", dependencies=[Depends(user_rate_limit)])

SeverityName = Literal["critical", "warning", "safe", "info"]
StatusName = Literal["open", "acknowledged", "escalated", "resolved"]
SortName = Literal["-detectedAt", "detectedAt"]
Limit = Annotated[int, Query(ge=1, le=100)]
# Longueur et forme vérifiées par le décodeur : tout curseur invalide donne le même 400.
Cursor = Annotated[str | None, Query()]
StepId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{1,64}$")]

# Les listes blanches des paramètres suivent les énumérations du schéma.
if {s.value for s in Severity} != set(get_args(SeverityName)) or {
    s.value for s in IncidentStatus
} != set(get_args(StatusName)):
    raise RuntimeError("filtres d'incidents désaccordés des énumérations")


class PlaybookProgressBody(StrictModel):
    done: Annotated[list[StepId], Field(max_length=50)]


@router.get(
    "",
    dependencies=[
        Depends(query_whitelist("limit", "cursor", "sort", repeatable=("severity", "status")))
    ],
)
async def incidents_feed(
    request: Request,
    principal: CurrentPrincipal,
    severity: Annotated[list[SeverityName], Query(max_length=4)] = [],  # noqa: B006
    status: Annotated[list[StatusName], Query(max_length=4)] = [],  # noqa: B006
    sort: SortName = "-detectedAt",
    limit: Limit = 25,
    cursor: Cursor = None,
) -> dict[str, Any]:
    deps = api_deps(request)
    filters = IncidentFilters(tuple(severity), tuple(status), sort)
    async with tenant_session(deps.sessions, principal.organization_id) as session:
        return await list_incidents(
            session,
            request.app.state.cursors,
            principal.organization_id,
            filters,
            limit=limit,
            cursor=cursor,
        )


@router.get("/{id}", dependencies=[Depends(query_whitelist())])
async def incident(
    incident_id: Annotated[str, Path(alias="id")], request: Request, principal: CurrentPrincipal
) -> Any:
    deps = api_deps(request)
    async with tenant_session(deps.sessions, principal.organization_id) as session:
        found, detail = await incident_detail(session, principal.organization_id, incident_id)
    # Après la lecture, dans sa propre transaction, au mieux : un échec n'empêche pas l'affichage.
    await views.record_view(deps, principal.organization_id, principal.user_id, found)
    return detail


async def _transition(
    request: Request, principal: CsrfPrincipal, incident_id: str, target: IncidentStatus
) -> dict[str, str]:
    async with mutation(api_deps(request), principal.organization_id) as session:
        return await change_status(
            session, principal.organization_id, principal.user_id, incident_id, target
        )


@router.post("/{id}/acknowledge", dependencies=[Depends(query_whitelist())])
async def acknowledge(
    incident_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    return await _transition(request, principal, incident_id, IncidentStatus.ACKNOWLEDGED)


@router.post("/{id}/resolve", dependencies=[Depends(query_whitelist())])
async def resolve(
    incident_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    return await _transition(request, principal, incident_id, IncidentStatus.RESOLVED)


@router.post("/{id}/escalate", dependencies=[Depends(query_whitelist())])
async def escalate(
    incident_id: Annotated[str, Path(alias="id")], request: Request, principal: CsrfPrincipal
) -> Any:
    return await _transition(request, principal, incident_id, IncidentStatus.ESCALATED)


@router.get("/{id}/playbook-progress", dependencies=[Depends(query_whitelist())])
async def get_playbook(
    incident_id: Annotated[str, Path(alias="id")], request: Request, principal: CurrentPrincipal
) -> Any:
    async with tenant_session(api_deps(request).sessions, principal.organization_id) as session:
        return await playbook_progress(session, principal.organization_id, incident_id)


@router.put("/{id}/playbook-progress", dependencies=[Depends(query_whitelist())])
async def put_playbook(
    incident_id: Annotated[str, Path(alias="id")],
    body: PlaybookProgressBody,
    request: Request,
    principal: CsrfPrincipal,
) -> Any:
    async with mutation(api_deps(request), principal.organization_id) as session:
        return await set_playbook_progress(
            session, principal.organization_id, principal.user_id, incident_id, body.done
        )


@router.get("/{id}/activity", dependencies=[Depends(query_whitelist("limit", "cursor"))])
async def activity(
    incident_id: Annotated[str, Path(alias="id")],
    request: Request,
    principal: CurrentPrincipal,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Any:
    async with tenant_session(api_deps(request).sessions, principal.organization_id) as session:
        return await incident_activity(
            session,
            request.app.state.cursors,
            principal.organization_id,
            incident_id,
            limit=limit,
            cursor=cursor,
            action_ids=ACTION_IDS,
        )


@router.post("/{id}/actions", dependencies=[Depends(query_whitelist())])
async def prepare(
    incident_id: Annotated[str, Path(alias="id")],
    body: Annotated[PrepareActionRequest, Body()],
    request: Request,
    principal: CsrfPrincipal,
) -> Any:
    async with mutation(api_deps(request), principal.organization_id) as session:
        return await prepare_action(
            session, principal.organization_id, principal.user_id, incident_id, body
        )
