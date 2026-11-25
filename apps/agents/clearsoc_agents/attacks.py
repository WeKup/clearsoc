"""Attaques tracées sur la carte (D-16) : quelles alertes, quel type, d'où, vers où.

Une alerte devient une attaque si, et seulement si :
- elle est critique ou warning ;
- son type se déduit de l'OCSF : échec d'authentification ou R-BRUTEFORCE → `brute-force`,
  finding `ddos` → `ddos`, finding `recon` → `scan`, finding `api-abuse` → `api-abuse` ;
- son IP d'origine est **publique**. Exception : les blocs de documentation RFC 5737
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), admis pour les sources de démo seulement ;
- son origine est localisée. Source de DÉMO : par l'événement (`src_endpoint.geo`, le
  scénario la fournit). Source RÉELLE : uniquement par la base locale (`geoip.py`) ; ce que la
  source déclare dans l'événement est ignoré, ce n'est jamais un privilège ;
- la région de la source, si elle en a une, est dans la table statique
  (`clearsoc_shared.regions`). Sans région (toute source qui n'est pas rattachée à une région
  cloud, une source de démo sans région), l'attaque est enregistrée SANS position de cible :
  l'attaquant s'affiche, sans ligne. La cible n'est qu'un décor, jamais une condition.

Une attaque qui n'est pas une attaque (adresse privée, simple information, type inconnu) est un
filtre : rien à dire. Une attaque qui ne peut pas être placée faute de position d'ORIGINE est une
perte : jamais en silence (`note_unplaced` : WARNING et compteur). Une ligne fausse sur la carte
serait pire qu'une ligne absente, mais une ligne absente doit se voir.
"""

import ipaddress
import logging
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from clearsoc_agents.rules import (
    R_BRUTEFORCE,
    R_BRUTEFORCE_SUCCESS,
    has_finding_type,
    is_auth_failure,
)
from clearsoc_agents.text import bounded
from clearsoc_shared.enums import AttackType, Severity
from clearsoc_shared.ocsf import FindingType, GeoLocation, OcsfEvent

LABEL_MAX = 64

log = logging.getLogger("clearsoc.agents.attacks")

# Attaques détectées mais non placées sur la carte, par raison. Compteur du processus : il repart
# de zéro au redémarrage des agents (la ligne de journal, elle, porte le total courant).
UNPLACED: Counter[str] = Counter()
NO_ORIGIN_POSITION = "no-origin-position"

DEFAULT_LABELS = {
    AttackType.BRUTE_FORCE: "Brute force",
    AttackType.SCAN: "Scan",
    AttackType.DDOS: "DDoS",
    AttackType.API_ABUSE: "Abus API",
}

_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


@dataclass(frozen=True)
class GeoPoint:
    country_code: str
    country_name: str
    lon: float
    lat: float


# IP → localisation, ou None. Branché sur la base .mmdb locale (`geoip.py`).
Geolocator = Callable[[str], Awaitable[GeoPoint | None]]


async def no_geolocation(ip: str) -> GeoPoint | None:
    return None


def attack_type(event: OcsfEvent, rule_ids: list[str] | tuple[str, ...]) -> AttackType | None:
    if R_BRUTEFORCE in rule_ids or R_BRUTEFORCE_SUCCESS in rule_ids or is_auth_failure(event):
        return AttackType.BRUTE_FORCE
    if has_finding_type(event, FindingType.DDOS):
        return AttackType.DDOS
    if has_finding_type(event, FindingType.RECON):
        return AttackType.SCAN
    if has_finding_type(event, FindingType.API_ABUSE):
        return AttackType.API_ABUSE
    return None


def is_mappable_ip(ip: str, *, demo: bool) -> bool:
    """Publique, ou de documentation (RFC 5737) pour une source de démo. Jamais privée,
    réservée, de bouclage, de lien local ni multicast."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # `is_global` vaut True pour le multicast (224.0.0.0/4) : à exclure explicitement.
    if address.is_global and not address.is_multicast:
        return True
    return demo and any(address in network for network in _DOCUMENTATION_NETWORKS)


def note_unplaced(reason: str, *, kind: AttackType, severity: str, service: str) -> int:
    """Signale une attaque détectée mais non placée. Aucune adresse, aucun nom, aucun texte venu
    d'une source : la raison, le type, la sévérité et le service (valeurs de listes fermées)."""
    UNPLACED[reason] += 1
    total = UNPLACED[reason]
    log.warning(
        "Attaque non placée sur la carte : raison=%s type=%s sévérité=%s service=%s total=%d",
        reason,
        kind.value,
        severity,
        service,
        total,
    )
    return total


def is_mappable_severity(severity: str) -> bool:
    return severity in (Severity.CRITICAL.value, Severity.WARNING.value)


def origin_from_event(event: OcsfEvent) -> GeoPoint | None:
    geo = event.src_endpoint.geo if event.src_endpoint is not None else None
    if geo is None or geo.country_code is None or geo.lat is None or geo.lon is None:
        return None
    return GeoPoint(
        country_code=geo.country_code,
        country_name=geo.country_name or geo.country_code,
        lon=geo.lon,
        lat=geo.lat,
    )


def label_for(event: OcsfEvent, kind: AttackType) -> str:
    title = event.finding.title if event.finding is not None else None
    return bounded(title, LABEL_MAX) if title else DEFAULT_LABELS[kind]


async def localize_event(
    event: OcsfEvent | None, *, demo: bool, geolocate: Geolocator
) -> OcsfEvent | None:
    """L'événement tel que l'Analyst l'affiche : la position de `src_endpoint` vient du
    scénario pour une source de démo, de la base locale pour toute autre. Ce que dit une vraie
    source est écarté : elle ne choisit pas son pays.

    Affichage seulement (carte, textes) : cette valeur n'entre dans aucune règle (voir
    `tests/rules/test_country_never_decides.py`)."""
    if event is None or event.src_endpoint is None or demo:
        return event
    endpoint = event.src_endpoint
    point = (
        await geolocate(endpoint.ip)
        if endpoint.ip and is_mappable_ip(endpoint.ip, demo=False)
        else None
    )
    geo = (
        GeoLocation(
            country_code=point.country_code,
            country_name=point.country_name,
            lat=point.lat,
            lon=point.lon,
        )
        if point is not None
        else None
    )
    return event.model_copy(update={"src_endpoint": endpoint.model_copy(update={"geo": geo})})
