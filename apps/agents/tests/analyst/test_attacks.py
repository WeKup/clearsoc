"""Attaques sur la carte (D-16) : mapping, IP publiques seulement, table des régions."""

import logging
from typing import Any

import pytest
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import clearsoc_agents.attacks as attacks_module
from agents_support import (
    ATTACKER_IP,
    T0,
    create_org_with_source,
    detection,
    make_alert,
    rows_of,
)
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.attacks import GeoPoint, attack_type, is_mappable_ip
from clearsoc_agents.triage import TriageAgent
from clearsoc_db.models import Attack, Incident
from clearsoc_queue.streams import Delivery
from clearsoc_shared.enums import AttackType
from clearsoc_shared.regions import REGIONS, region_location

Sessions = async_sessionmaker[AsyncSession]
GEO = {"country_code": "NL", "country_name": "Pays-Bas", "lat": 52.37, "lon": 4.90}


# --- Fonctions pures ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip", "demo", "expected"),
    [
        ("185.220.101.34", False, True),
        ("2a01:4f8::1", False, True),
        ("10.0.0.5", False, False),
        ("192.168.1.10", True, False),  # privée : jamais, même en démo
        ("172.16.0.1", False, False),
        ("127.0.0.1", True, False),
        ("169.254.169.254", True, False),  # métadonnées cloud, lien local
        ("fe80::1", False, False),
        ("224.0.0.1", False, False),
        ("100.64.0.1", False, False),  # CGNAT
        ("203.0.113.42", True, True),  # RFC 5737 : admis pour la démo
        ("198.51.100.7", True, True),
        ("192.0.2.1", True, True),
        ("203.0.113.42", False, False),  # … mais pas pour une source réelle
        ("pas-une-ip", False, False),
    ],
)
def test_only_public_ips_go_on_the_map(ip: str, demo: bool, expected: bool) -> None:
    assert is_mappable_ip(ip, demo=demo) is expected


@pytest.mark.parametrize(
    ("fields", "rules", "expected"),
    [
        ({"class_uid": 3002, "category_uid": 3, "status_id": 2}, [], AttackType.BRUTE_FORCE),
        ({}, ["R-BRUTEFORCE"], AttackType.BRUTE_FORCE),
        ({"finding": {"types": ["ddos"]}}, [], AttackType.DDOS),
        ({"finding": {"types": ["recon"]}}, [], AttackType.SCAN),
        ({"finding": {"types": ["api-abuse"]}}, [], AttackType.API_ABUSE),
        ({"finding": {"types": ["secret-exposed"]}}, [], None),
        ({"class_uid": 3002, "category_uid": 3, "status_id": 1}, [], None),  # connexion réussie
    ],
)
def test_attack_type_mapping(fields: dict[str, Any], rules: list[str], expected: Any) -> None:
    assert attack_type(detection(**fields), rules) == expected


def test_region_table_is_valid() -> None:
    assert region_location("eu-west-3") == region_location("EU-WEST-3 ")
    assert region_location("eu-west-3") is not None
    assert region_location("mars-north-1") is None
    assert region_location(None) is None
    for name, place in REGIONS.items():
        assert name == name.strip().lower()
        assert -180 <= place.lon <= 180, name
        assert -90 <= place.lat <= 90, name


# --- Dans le pipeline --------------------------------------------------------------------


def _recon(ip: str = ATTACKER_IP, *, geo: dict[str, Any] | None = GEO, **fields: Any) -> Any:
    endpoint: dict[str, Any] = {"ip": ip}
    if geo is not None:
        endpoint["geo"] = geo
    return detection(
        ip=ip,
        src_endpoint=endpoint,
        finding={"title": "Port probe sur 22/tcp", "types": ["recon"]},
        **fields,
    )


async def _attacks(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    ev: Any,
    **source: Any,
) -> list[Attack]:
    src = await create_org_with_source(
        seed_sessions, **{"region": "eu-west-3", "name": "prod-eu-west-3", **source}
    )
    message = await make_alert(triage, agent_sessions, redis, src, ev)
    await analyst.process(Delivery(message, "1-0", 1))
    return await rows_of(agent_sessions, src.organization_id, Attack)


@pytest.mark.docker
async def test_mappable_alert_becomes_an_attack(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    [attack] = await _attacks(
        seed_sessions, agent_sessions, redis, triage, analyst, _recon(), is_demo=True
    )
    assert (attack.attack_type, attack.label, attack.severity) == (
        "scan",
        "Port probe sur 22/tcp",
        "critical",
    )
    assert (attack.country_code, attack.country_name) == ("NL", "Pays-Bas")
    assert (attack.origin_lon, attack.origin_lat) == (4.90, 52.37)
    assert (attack.target_name, attack.target_lon, attack.target_lat) == (
        "prod-eu-west-3",
        2.35,
        48.86,
    )
    assert attack.at == T0
    assert attack.alert_id is not None
    assert attack.incident_id is not None


@pytest.mark.docker
@pytest.mark.parametrize(
    ("ev", "source"),
    [
        pytest.param(_recon("10.1.2.3"), {}, id="ip-privee"),
        pytest.param(_recon("203.0.113.9"), {}, id="rfc5737-source-reelle"),
        pytest.param(detection(), {}, id="type-inconnu"),
        pytest.param(_recon(severity_id=1), {}, id="info"),
    ],
)
async def test_no_attack_when_it_is_not_one(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    ev: Any,
    source: dict[str, Any],
) -> None:
    assert await _attacks(seed_sessions, agent_sessions, redis, triage, analyst, ev, **source) == []


@pytest.mark.docker
async def test_documentation_ips_are_mapped_for_demo_sources(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    attacks = await _attacks(
        seed_sessions, agent_sessions, redis, triage, analyst, _recon("203.0.113.9"), is_demo=True
    )
    assert [str(a.ip) for a in attacks] == ["203.0.113.9"]


@pytest.mark.docker
async def test_geolocator_is_used_when_the_event_has_no_location(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent
) -> None:
    asked: list[str] = []

    async def geolocate(ip: str) -> GeoPoint | None:
        asked.append(ip)
        return GeoPoint("FR", "France", 2.35, 48.86)

    agent = AnalystAgent(agent_sessions, redis, geolocate=geolocate)
    [attack] = await _attacks(seed_sessions, agent_sessions, redis, triage, agent, _recon(geo=None))
    assert asked == [ATTACKER_IP]
    assert attack.country_code == "FR"


@pytest.mark.docker
async def test_event_location_is_not_resolved_again(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent
) -> None:
    async def geolocate(ip: str) -> GeoPoint | None:
        raise AssertionError("ne doit pas être appelé")

    agent = AnalystAgent(agent_sessions, redis, geolocate=geolocate)
    attacks = await _attacks(
        seed_sessions, agent_sessions, redis, triage, agent, _recon(), is_demo=True
    )
    assert len(attacks) == 1


# --- Le pays vient de la base locale, jamais de la source (3.3) -------------------------


def _fixed(point: GeoPoint | None, asked: list[str] | None = None) -> Any:
    async def geolocate(ip: str) -> GeoPoint | None:
        if asked is not None:
            asked.append(ip)
        return point

    return geolocate


@pytest.mark.docker
async def test_a_real_source_never_gets_to_choose_the_country(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent
) -> None:
    """Une source réelle (ou un webhook) qui déclare `geo` ne place pas l'attaque : sans base
    locale, pas d'attaque ; avec la base, c'est la base qui décide."""
    nobody = AnalystAgent(agent_sessions, redis)  # aucun géolocaliseur
    assert await _attacks(seed_sessions, agent_sessions, redis, triage, nobody, _recon()) == []

    asked: list[str] = []
    agent = AnalystAgent(
        agent_sessions, redis, geolocate=_fixed(GeoPoint("FR", "France", 2.3, 48.8), asked)
    )
    [attack] = await _attacks(seed_sessions, agent_sessions, redis, triage, agent, _recon())
    assert asked == [ATTACKER_IP]
    assert (attack.country_code, attack.country_name) == ("FR", "France")  # pas "NL" de la source
    assert (attack.origin_lon, attack.origin_lat) == (2.3, 48.8)


@pytest.mark.docker
async def test_a_real_source_country_never_reaches_the_incident_text(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent
) -> None:
    ev = detection(src_endpoint={"ip": ATTACKER_IP, "geo": {**GEO, "country_name": "Atlantide"}})
    agent = AnalystAgent(
        agent_sessions, redis, geolocate=_fixed(GeoPoint("FR", "France", 2.3, 48.8))
    )
    src = await create_org_with_source(seed_sessions, region="eu-west-3", name="prod-eu-west-3")
    message = await make_alert(triage, agent_sessions, redis, src, ev)
    await agent.process(Delivery(message, "1-0", 1))
    [incident] = await rows_of(agent_sessions, src.organization_id, Incident)
    text = f"{incident.title} {incident.summary_json} {incident.reasoning}"
    assert "Atlantide" not in text


@pytest.mark.docker
async def test_a_demo_scenario_keeps_its_own_country_and_is_not_resolved_again(
    seed_sessions: Sessions, agent_sessions: Sessions, redis: aioredis.Redis, triage: TriageAgent
) -> None:
    asked: list[str] = []
    agent = AnalystAgent(
        agent_sessions, redis, geolocate=_fixed(GeoPoint("FR", "France", 2.3, 48.8), asked)
    )
    [attack] = await _attacks(
        seed_sessions, agent_sessions, redis, triage, agent, _recon(), is_demo=True
    )
    assert asked == []
    assert attack.country_code == "NL"


@pytest.mark.docker
@pytest.mark.parametrize("ip", ["203.0.113.9", "10.1.2.3", "127.0.0.1", "224.0.0.1"])
async def test_non_public_addresses_of_a_real_source_are_never_geolocated(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    ip: str,
) -> None:
    asked: list[str] = []
    agent = AnalystAgent(
        agent_sessions, redis, geolocate=_fixed(GeoPoint("FR", "France", 2.3, 48.8), asked)
    )
    assert await _attacks(seed_sessions, agent_sessions, redis, triage, agent, _recon(ip)) == []
    assert asked == []


@pytest.mark.docker
@pytest.mark.parametrize(
    "point",
    [None, GeoPoint("FR", "France", 2.3, 48.8), GeoPoint("KP", "Corée du Nord", 125.7, 39.0)],
    ids=["inconnu", "france", "coree-du-nord"],
)
async def test_the_country_never_changes_the_severity_of_the_incident(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    point: GeoPoint | None,
) -> None:
    agent = AnalystAgent(agent_sessions, redis, geolocate=_fixed(point))
    src = await create_org_with_source(seed_sessions, region="eu-west-3", name="prod-eu-west-3")
    message = await make_alert(triage, agent_sessions, redis, src, _recon(geo=None))
    await agent.process(Delivery(message, "1-0", 1))
    [incident] = await rows_of(agent_sessions, src.organization_id, Incident)
    assert incident.severity == "critical"  # R-SOURCE-HIGH, quel que soit le pays


# --- Aucune attaque perdue en silence (3.7) -----------------------------------------------
#
# Le pipeline abandonnait une attaque dont la SOURCE n'a pas de région (donc pas de position de
# cible) : sans erreur, sans trace. C'est le cas de toute source réelle GitHub ou webhook, et des
# sources de démo sans région. La cible n'est qu'un décor : l'attaquant s'affiche sans ligne.

UNKNOWN_REGIONS = [
    pytest.param({"region": None}, id="sans-region"),
    pytest.param({"region": "mars-north-1"}, id="region-inconnue"),
]


@pytest.mark.docker
@pytest.mark.parametrize("source", UNKNOWN_REGIONS)
async def test_a_demo_source_without_a_target_position_still_gives_an_attack(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    source: dict[str, Any],
) -> None:
    [attack] = await _attacks(
        seed_sessions, agent_sessions, redis, triage, analyst, _recon(), is_demo=True, **source
    )
    assert (str(attack.ip), attack.country_code) == (ATTACKER_IP, "NL")
    assert (attack.origin_lon, attack.origin_lat) == (4.90, 52.37)
    assert attack.target_name == "prod-eu-west-3"
    assert (attack.target_lon, attack.target_lat) == (None, None)


@pytest.mark.docker
@pytest.mark.parametrize("service", ["github", "webhook"])
async def test_a_real_source_without_a_region_still_puts_the_attacker_on_the_map(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    service: str,
) -> None:
    """GitHub et les webhooks réels n'ont jamais de région : leurs attaques ne se perdent pas."""
    agent = AnalystAgent(
        agent_sessions, redis, geolocate=_fixed(GeoPoint("FR", "France", 2.3, 48.8))
    )
    [attack] = await _attacks(
        seed_sessions,
        agent_sessions,
        redis,
        triage,
        agent,
        _recon(),
        service=service,
        region=None,
        name="acme-corp",
    )
    assert (attack.country_code, attack.origin_lon, attack.origin_lat) == ("FR", 2.3, 48.8)
    assert attack.target_name == "acme-corp"
    assert (attack.target_lon, attack.target_lat) == (None, None)


@pytest.mark.docker
@pytest.mark.parametrize("demo", [True, False])
async def test_an_attack_that_cannot_be_placed_is_signalled_and_counted(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    caplog: pytest.LogCaptureFixture,
    demo: bool,
) -> None:
    """Adresse publique mais aucune position d'origine (base locale absente, adresse inconnue,
    scénario sans `geo`) : pas de ligne possible, et c'est dit : un WARNING structuré, sans
    adresse ni nom, et un compteur par raison."""
    attacks_module.UNPLACED.clear()
    agent = AnalystAgent(agent_sessions, redis, geolocate=_fixed(None))
    with caplog.at_level(logging.WARNING, logger="clearsoc.agents.attacks"):
        found = await _attacks(
            seed_sessions,
            agent_sessions,
            redis,
            triage,
            agent,
            _recon(geo=None),
            is_demo=demo,
        )
    assert found == []
    assert attacks_module.UNPLACED == {"no-origin-position": 1}
    [record] = [r for r in caplog.records if r.name == "clearsoc.agents.attacks"]
    assert record.levelno == logging.WARNING
    assert record.getMessage() == (
        "Attaque non placée sur la carte : raison=no-origin-position type=scan"
        " sévérité=critical service=aws total=1"
    )
    assert ATTACKER_IP not in record.getMessage()


@pytest.mark.docker
async def test_what_is_not_an_attack_is_never_signalled(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Adresse privée, simple information ou type inconnu : un filtre, pas une perte."""
    attacks_module.UNPLACED.clear()
    with caplog.at_level(logging.WARNING, logger="clearsoc.agents.attacks"):
        for ev in (_recon("10.1.2.3"), _recon(severity_id=1), detection()):
            await _attacks(seed_sessions, agent_sessions, redis, triage, analyst, ev)
    assert attacks_module.UNPLACED == {}
    assert [r for r in caplog.records if r.name == "clearsoc.agents.attacks"] == []
