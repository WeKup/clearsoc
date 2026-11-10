"""Actions de réponse : PRÉPARÉES, jamais exécutées en Phase 1.

Le front n'envoie jamais une commande : il envoie un identifiant d'action pris dans la liste
blanche `ACTIONS` et des paramètres validés par le schéma strict de CETTE action (un
schéma par action, union discriminée sur `actionId` : un identifiant inconnu donne 422).

Préparer une action :
1. l'incident doit appartenir à l'organisation de la session (sinon 404, comme partout) ;
2. la cible doit faire partie de l'incident (entité `ip`, `resource` ou `credential`
   enregistrée par l'Analyst), sinon 422 `target_not_in_incident` ;
3. une ligne `action_prepared` est écrite dans le journal de l'incident, dans la même
   transaction ;
4. la réponse décrit en clair ce qui serait fait.

Rien d'autre : ni commande, ni shell, ni appel de SDK. L'exécution arrivera avec les
connecteurs (Phase 3), après validation humaine, par des appels de SDK fixes. Ce module
n'importe rien qui puisse agir hors du processus (test d'architecture).
"""

import ipaddress
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, StringConstraints
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from clearsoc_db.models import IncidentEntity
from clearsoc_shared.enums import ActivityAction
from clearsoc_shared.redact import mask_secret

from ..errors import ApiError
from ..schemas import StrictModel
from . import journal
from .incidents import find_incident

NOT_EXECUTED = (
    "Rien n'est exécuté : l'exécution arrivera avec les connecteurs, après validation humaine."
)

# --- Paramètres, un schéma par action --------------------------------------------------------

# Identifiant d'une clé d'accès AWS (jamais la clé secrète, qui fait 40 caractères).
_ACCESS_KEY_ID = re.compile(r"(AKIA|ASIA)[A-Z0-9]{16}", re.ASCII)
# Nom ou ARN de ressource : pas d'espace, pas de métacaractère de shell, rien à interpréter.
_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+=@-]{0,254}", re.ASCII)
# Plages de documentation (RFC 5737, RFC 3849) : celles du simulateur et des tests. Elles ne
# sont pas « globales » au sens de l'IANA, mais ne désignent aucun réseau interne.
_DOCUMENTATION = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def _access_key_id(value: str) -> str:
    if not _ACCESS_KEY_ID.fullmatch(value):
        raise ValueError("identifiant de clé d'accès attendu (AKIA… ou ASIA…, 20 caractères)")
    return value


def _public_ip(value: str) -> str:
    """Une adresse IP publique, sous sa forme canonique.

    Refusées : privées (RFC 1918, ULA), CGNAT, boucle locale, lien local (dont l'adresse des
    métadonnées du cloud), non spécifiée, réservée, diffusion, multidiffusion, et leurs
    formes IPv4 encapsulées dans IPv6. Aussi : un réseau (CIDR), un port, des zéros de tête,
    des espaces, un nom d'hôte.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("adresse IP attendue") from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    documentation = any(address in network for network in _DOCUMENTATION)
    if address.is_multicast or not (address.is_global or documentation):
        raise ValueError("adresse IP publique attendue")
    return str(address)


def _resource(value: str) -> str:
    if not _RESOURCE.fullmatch(value):
        raise ValueError("nom de ressource attendu")
    return value


AccessKeyId = Annotated[str, StringConstraints(max_length=20), AfterValidator(_access_key_id)]
PublicIp = Annotated[str, StringConstraints(max_length=45), AfterValidator(_public_ip)]
ResourceName = Annotated[str, StringConstraints(max_length=255), AfterValidator(_resource)]


@dataclass(frozen=True)
class Target:
    """Ce que vise l'action : son genre d'entité, et sa forme affichable (masquée)."""

    kind: Literal["credential", "ip", "resource"]
    value: str
    shown: str


class DisableAccessKeyParams(StrictModel):
    accessKeyId: AccessKeyId  # noqa: N815 - nom du champ JSON

    def target(self) -> Target:
        # L'identifiant n'est pas un secret, mais il est masqué partout comme ailleurs.
        return Target("credential", self.accessKeyId, mask_secret(self.accessKeyId))


class BlockIpParams(StrictModel):
    ip: PublicIp

    def target(self) -> Target:
        return Target("ip", self.ip, self.ip)


class ClosePublicAccessParams(StrictModel):
    resource: ResourceName

    def target(self) -> Target:
        return Target("resource", self.resource, self.resource)


class DisableAccessKey(StrictModel):
    actionId: Literal["ACTION_DISABLE_ACCESS_KEY"]  # noqa: N815
    params: DisableAccessKeyParams


class BlockIp(StrictModel):
    actionId: Literal["ACTION_BLOCK_IP"]  # noqa: N815
    params: BlockIpParams


class ClosePublicAccess(StrictModel):
    actionId: Literal["ACTION_CLOSE_PUBLIC_ACCESS"]  # noqa: N815
    params: ClosePublicAccessParams


ActionRequest = DisableAccessKey | BlockIp | ClosePublicAccess
PrepareActionRequest = Annotated[ActionRequest, Field(discriminator="actionId")]

# --- Registre : la liste blanche ---------------------------------------------------------------

# action → ce que dirait l'aperçu. Rien d'autre n'est associé à une action en Phase 1.
ACTIONS: Mapping[str, Callable[[Target], str]] = MappingProxyType(
    {
        "ACTION_DISABLE_ACCESS_KEY": lambda t: (
            f"Désactiver la clé d'accès {t.shown} (statut Inactive dans IAM), sans la"
            f" supprimer. {NOT_EXECUTED}"
        ),
        "ACTION_BLOCK_IP": lambda t: (
            f"Bloquer les connexions entrantes depuis l'adresse {t.shown}. {NOT_EXECUTED}"
        ),
        "ACTION_CLOSE_PUBLIC_ACCESS": lambda t: (
            f"Retirer l'accès public de la ressource {t.shown}. {NOT_EXECUTED}"
        ),
    }
)
ACTION_IDS = frozenset(ACTIONS)


# --- Préparation -----------------------------------------------------------------------------


async def _in_incident(session: AsyncSession, incident_id: uuid.UUID, target: Target) -> bool:
    if target.kind == "credential":
        # L'empreinte se calcule avec le sel de l'organisation, que l'API ne lit pas (0010).
        found = await session.execute(
            text("SELECT incident_has_credential(:incident, :uid)"),
            {"incident": incident_id, "uid": target.value},
        )
        return bool(found.scalar_one())
    values = await session.execute(
        select(IncidentEntity.value).where(
            IncidentEntity.incident_id == incident_id, IncidentEntity.kind == target.kind
        )
    )
    if target.kind == "ip":
        wanted = ipaddress.ip_address(target.value)
        for (value,) in values:
            try:
                if ipaddress.ip_address(value) == wanted:
                    return True
            except ValueError:
                continue
        return False
    return any(value == target.value for (value,) in values)


async def prepare_action(
    session: AsyncSession,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    raw_id: str,
    request: ActionRequest,
) -> dict[str, str]:
    incident = await find_incident(session, organization_id, raw_id)
    describe = ACTIONS[request.actionId]
    target = request.params.target()
    if not await _in_incident(session, incident.id, target):
        raise ApiError(422, "target_not_in_incident")
    await journal.record(
        session,
        organization_id=organization_id,
        actor=journal.user_actor(user_id),
        action=ActivityAction.ACTION_PREPARED,
        incident_id=incident.id,
        metadata={"actionId": request.actionId, "status": "prepared", "target": target.shown},
    )
    return {
        "status": "prepared",
        "actionId": request.actionId,
        "incidentId": incident.public_id,
        "preview": describe(target),
    }
