"""Corrélation sur l'identité d'une credential (0007, revu en 3.1) : empreinte salée.

Une clé exposée dans un dépôt puis utilisée depuis une adresse externe n'a ni IP ni ressource
en commun avec son usage. L'Analyst les relie par une entité `credential` dont la valeur est
`HMAC-SHA256(sel de l'organisation, identifiant complet)`.

Depuis 3.1, l'empreinte est calculée par le connecteur (ou le simulateur), sur la valeur
complète, AVANT le masquage (`clearsoc_shared.fingerprint.protect_credential`) : l'événement
porte `credential_uid` masqué (affichage) et `credential_fingerprint` (corrélation). L'Analyst
ne corrèle que sur l'empreinte : un masque seul (`AKIA••••MPLE`, 4 caractères discriminants)
ne corrèle jamais.

Garanties testées : un seul incident pour la même clé (même organisation, 15 minutes),
jamais entre organisations (avec et sans RLS), jamais vers un incident résolu, bornes de la
fenêtre, et aucune valeur en clair ni en base ni dans les empreintes d'une autre organisation.
"""

import uuid
from datetime import timedelta

import pytest
import redis.asyncio as aioredis
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents_support import (
    T0,
    add_source,
    create_org_with_source,
    event,
    incidents_of,
    make_alert,
    rows_of,
)
from clearsoc_agents.analyst import AnalystAgent
from clearsoc_agents.correlation import CORRELATION_WINDOW
from clearsoc_agents.triage import TriageAgent
from clearsoc_connectors.github import Feed, normalize_record, raw_record
from clearsoc_connectors.ingest import SourceRef
from clearsoc_db.models import Incident, IncidentEntity, Organization, RawEvent
from clearsoc_db.tenancy import tenant_session
from clearsoc_queue.streams import Delivery, StreamMessage
from clearsoc_shared.fingerprint import credential_fingerprint, protect_credential
from clearsoc_shared.ocsf import OcsfEvent
from github_support import fixture

pytestmark = pytest.mark.docker

Sessions = async_sessionmaker[AsyncSession]
KEY = "AKIAIOSFODNN7EXAMPLE"
SAME_MASK = "AKIAZZZZZZZZZZZZMPLE"  # une autre clé, au même masque AKIA••••MPLE
minute = timedelta(minutes=1)
second = timedelta(seconds=1)


def _d(message: StreamMessage, n: int = 1) -> Delivery:
    return Delivery(message, f"{n}-0", 1)


def _identity(key: str, salt: str | None) -> dict[str, str]:
    """Ce que fournit un connecteur : le masque, et l'empreinte si la valeur est complète."""
    identity = protect_credential(key, salt)
    found = {"credential_uid": identity.masked}
    if identity.fingerprint:
        found["credential_fingerprint"] = identity.fingerprint
    return found


async def _salt(sessions: Sessions, org: uuid.UUID) -> str:
    async with tenant_session(sessions, org) as session:
        salt: str = (
            await session.execute(select(Organization.entity_salt).where(Organization.id == org))
        ).scalar_one()
    return salt


def exposed(salt: str | None, key: str = KEY, at: object = T0) -> OcsfEvent:
    """Le secret dans un dépôt : ni IP, ressource = le dépôt."""
    return event(
        class_uid=2004,
        category_uid=2,
        activity_id=1,
        severity_id=3,
        time=at,
        message="Secret détecté",
        resource={"type": "repository", "name": "acme-corp/api-gateway", "uid": "R_1"},
        finding={"title": "Clé exposée", "types": ["secret-exposed"], **_identity(key, salt)},
        metadata={"service": "github", "original_event_id": uuid.uuid4().hex},
    )


def used(
    salt: str | None, key: str = KEY, at: object = T0 + 7 * minute, ip: str = "198.51.100.23"
) -> OcsfEvent:
    """La même clé utilisée depuis une adresse externe : autre IP, autre ressource."""
    return event(
        class_uid=2004,
        category_uid=2,
        activity_id=1,
        severity_id=4,
        time=at,
        message="Appel depuis une adresse malveillante",
        actor={"user": "deploy-bot", **_identity(key, salt)},
        src_endpoint={"ip": ip},
        finding={"title": "Appel suspect"},
        metadata={"service": "aws", "original_event_id": uuid.uuid4().hex},
    )


async def _analyze(
    triage: TriageAgent,
    analyst: AnalystAgent,
    sessions: Sessions,
    redis: aioredis.Redis,
    pairs: list[tuple[SourceRef, OcsfEvent]],
) -> None:
    messages = [await make_alert(triage, sessions, redis, src, ev) for src, ev in pairs]
    for n, message in enumerate(messages, start=1):
        await analyst.process(_d(message, n))


async def test_same_key_exposed_then_used_gives_one_critical_incident(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github", name="acme-corp")
    cloud = await add_source(seed_sessions, repo.organization_id, name="prod-eu-west-3")
    salt = await _salt(agent_sessions, repo.organization_id)
    await _analyze(
        triage, analyst, agent_sessions, redis, [(repo, exposed(salt)), (cloud, used(salt))]
    )

    [incident] = await incidents_of(agent_sessions, repo.organization_id)
    assert (incident.alert_count, incident.severity) == (2, "critical")
    assert "Sept minutes plus tard, elle a été utilisée" in incident.summary_json["happened"]


async def test_the_key_is_stored_as_a_salted_fingerprint_only(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    salt = await _salt(agent_sessions, repo.organization_id)
    await _analyze(
        triage, analyst, agent_sessions, redis, [(repo, exposed(salt)), (cloud, used(salt))]
    )

    entities = await rows_of(agent_sessions, repo.organization_id, IncidentEntity)
    credentials = [e for e in entities if e.kind == "credential"]
    assert len(credentials) == 1  # vue deux fois, une seule entité
    assert credentials[0].value == credential_fingerprint(salt, KEY)
    assert credentials[0].value.startswith("hmac-sha256:")
    raw = await rows_of(agent_sessions, repo.organization_id, RawEvent)
    for stored in [e.value for e in entities] + [str(r.payload) + str(r.normalized) for r in raw]:
        assert KEY not in stored
        assert KEY[4:-4] not in stored


async def test_the_database_refuses_a_credential_in_clear(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github")
    salt = await _salt(agent_sessions, repo.organization_id)
    await _analyze(triage, analyst, agent_sessions, redis, [(repo, exposed(salt))])
    [incident] = await incidents_of(agent_sessions, repo.organization_id)
    in_clear = IncidentEntity(
        organization_id=repo.organization_id,
        incident_id=incident.id,
        kind="credential",
        value=KEY,
    )
    async with tenant_session(agent_sessions, repo.organization_id) as session:
        session.add(in_clear)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()


async def test_salts_differ_so_fingerprints_never_match_across_organizations(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
) -> None:
    a = await create_org_with_source(seed_sessions, "A")
    b = await create_org_with_source(seed_sessions, "B")
    salts = []
    for org in (a.organization_id, b.organization_id):
        async with tenant_session(agent_sessions, org) as session:
            salts.append(
                (
                    await session.execute(
                        select(Organization.entity_salt).where(Organization.id == org)
                    )
                ).scalar_one()
            )
    assert salts[0] != salts[1]
    assert len(salts[0]) == 64
    assert credential_fingerprint(salts[0], KEY) != credential_fingerprint(salts[1], KEY)


async def test_same_key_in_two_organizations_never_correlates(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    a = await create_org_with_source(seed_sessions, "A", service="github")
    b = await create_org_with_source(seed_sessions, "B")
    pairs = [
        (a, exposed(await _salt(agent_sessions, a.organization_id))),
        (b, used(await _salt(agent_sessions, b.organization_id))),
    ]
    await _analyze(triage, analyst, agent_sessions, redis, pairs)
    assert len(await incidents_of(agent_sessions, a.organization_id)) == 1
    assert len(await incidents_of(agent_sessions, b.organization_id)) == 1


async def test_without_rls_the_code_still_filters_the_organization(
    seed_sessions: Sessions,
    admin_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
) -> None:
    """Analyst en superuser (pas de RLS) et même sel forcé dans les deux organisations : la
    fusion reste impossible, le filtre explicite d'organisation suffit."""
    a = await create_org_with_source(seed_sessions, "A", service="github")
    b = await create_org_with_source(seed_sessions, "B")
    async with admin_sessions() as session, session.begin():
        await session.execute(update(Organization).values(entity_salt="sel-commun-" + "0" * 53))
    shared_salt = "sel-commun-" + "0" * 53
    unguarded = AnalystAgent(admin_sessions, redis)
    pairs = [(a, exposed(shared_salt)), (b, used(shared_salt))]
    await _analyze(triage, unguarded, agent_sessions, redis, pairs)
    for org in (a.organization_id, b.organization_id):
        [incident] = await incidents_of(agent_sessions, org)
        assert incident.alert_count == 1


async def test_a_resolved_incident_is_never_joined(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    salt = await _salt(agent_sessions, repo.organization_id)
    first = await make_alert(triage, agent_sessions, redis, repo, exposed(salt))
    await analyst.process(_d(first))
    async with tenant_session(seed_sessions, repo.organization_id) as session:
        await session.execute(update(Incident).values(status="resolved"))
    second = await make_alert(triage, agent_sessions, redis, cloud, used(salt))
    await analyst.process(_d(second, 2))
    assert len(await incidents_of(agent_sessions, repo.organization_id)) == 2


@pytest.mark.parametrize(
    ("gap", "same_incident"),
    [(CORRELATION_WINDOW, True), (CORRELATION_WINDOW + second, False)],
    ids=["15-min-pile", "15-min-et-1-s"],
)
async def test_window_bounds(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
    gap: timedelta,
    same_incident: bool,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    salt = await _salt(agent_sessions, repo.organization_id)
    await _analyze(
        triage,
        analyst,
        agent_sessions,
        redis,
        [(repo, exposed(salt)), (cloud, used(salt, at=T0 + gap))],
    )
    count = len(await incidents_of(agent_sessions, repo.organization_id))
    assert count == (1 if same_incident else 2)


async def test_another_key_does_not_correlate(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    salt = await _salt(agent_sessions, repo.organization_id)
    other = "AKIAI44QH8DHBEXAMPLE"
    await _analyze(
        triage,
        analyst,
        agent_sessions,
        redis,
        [(repo, exposed(salt)), (cloud, used(salt, key=other))],
    )
    assert len(await incidents_of(agent_sessions, repo.organization_id)) == 2


async def test_two_keys_with_the_same_mask_are_not_correlated(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    salt = await _salt(agent_sessions, repo.organization_id)
    first, second = exposed(salt), used(salt, key=SAME_MASK)
    assert first.finding is not None
    assert second.actor is not None
    assert first.finding.credential_uid == second.actor.credential_uid == "AKIA••••MPLE"
    await _analyze(triage, analyst, agent_sessions, redis, [(repo, first), (cloud, second)])
    assert len(await incidents_of(agent_sessions, repo.organization_id)) == 2


async def test_a_mask_alone_never_correlates(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """Sans empreinte (valeur complète inconnue de la source), le même masque ne relie rien."""
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    await _analyze(
        triage, analyst, agent_sessions, redis, [(repo, exposed(None)), (cloud, used(None))]
    )
    assert len(await incidents_of(agent_sessions, repo.organization_id)) == 2
    entities = await rows_of(agent_sessions, repo.organization_id, IncidentEntity)
    assert [e for e in entities if e.kind == "credential"] == []


async def test_the_same_key_seen_by_github_then_by_another_source_is_correlated(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """Le vrai chemin du connecteur GitHub (réponse de l'API → `raw_record` → `normalize`),
    puis l'usage de la clé vu par une autre source : un seul incident."""
    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id)
    salt = await _salt(agent_sessions, repo.organization_id)
    alert = fixture("secret_scanning_open.json")[0]
    alert["created_at"] = T0.isoformat()
    from_github = normalize_record(raw_record(Feed.SECRET_SCANNING, alert, salt=salt))
    await _analyze(
        triage, analyst, agent_sessions, redis, [(repo, from_github), (cloud, used(salt))]
    )
    [incident] = await incidents_of(agent_sessions, repo.organization_id)
    assert incident.alert_count == 2


async def test_application_role_cannot_change_the_salt(
    seed_sessions: Sessions, agent_sessions: Sessions
) -> None:
    """Le sel n'est modifiable par aucune route : le rôle applicatif n'a pas ce droit."""
    source = await create_org_with_source(seed_sessions)
    with pytest.raises(Exception, match="permission denied"):
        async with tenant_session(agent_sessions, source.organization_id) as session:
            await session.execute(text("UPDATE organizations SET entity_salt = 'x'"))


async def test_a_key_exposed_on_github_then_used_in_cloudtrail_gives_one_critical_incident(
    seed_sessions: Sessions,
    agent_sessions: Sessions,
    redis: aioredis.Redis,
    triage: TriageAgent,
    analyst: AnalystAgent,
) -> None:
    """Les deux vrais chemins des connecteurs, avec le sel de l'organisation : l'alerte secret
    scanning de GitHub (3.1), puis le `CreateUser` fait avec la même clé. IAM est un service
    global : l'événement est lu par la source AWS eu-west-3 en us-east-1 (3.2)."""
    from aws_support import memory_connector, standard_aws
    from github_support import walk

    repo = await create_org_with_source(seed_sessions, service="github")
    cloud = await add_source(seed_sessions, repo.organization_id, service="aws", name="prod")
    salt = await _salt(agent_sessions, repo.organization_id)
    alert = fixture("secret_scanning_open.json")[0]
    alert["created_at"] = T0.isoformat()
    from_github = normalize_record(raw_record(Feed.SECRET_SCANNING, alert, salt=salt))

    fake = standard_aws()  # source eu-west-3
    connector = memory_connector(fake, salt=salt)
    await connector.connect()
    pages = await walk(connector, since=T0 - 60 * minute, backfill=False)
    [create_user] = [
        r for p in pages for r in p.records if r.payload.get("EventName") == "CreateUser"
    ]
    assert create_user.payload["detail"]["awsRegion"] == "us-east-1"
    assert fake.kwargs("lookup_events", "cloudtrail@us-east-1")
    from_cloudtrail = connector.normalize(create_user).model_copy(update={"time": T0 + 9 * minute})

    await _analyze(
        triage, analyst, agent_sessions, redis, [(repo, from_github), (cloud, from_cloudtrail)]
    )
    [incident] = await incidents_of(agent_sessions, repo.organization_id)
    assert (incident.alert_count, incident.severity) == (2, "critical")
    raw = await rows_of(agent_sessions, repo.organization_id, RawEvent)
    for row in raw:
        assert KEY not in str(row.payload) + str(row.normalized)
