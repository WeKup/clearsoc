"""Outils des tests du connecteur AWS (importable par nom).

Aucun appel réseau. Deux façons de jouer AWS :

- `FakeAws` : de faux clients boto3 (une méthode par opération, réponses en file, erreurs
  `ClientError` construites comme botocore). Ils permettent des réponses MALFORMÉES, que le
  `Stubber` de botocore refuserait. Un client d'une autre région que celle de la source est
  nommé `service@région` (`cloudtrail@us-east-1` : la lecture des événements globaux).
- `stubbed_clients` : de VRAIS clients boto3 (sans réseau) derrière `botocore.stub.Stubber`,
  qui vérifie les paramètres envoyés et la forme des réponses contre le modèle officiel du
  service : si le connecteur se trompait de nom de paramètre, ces tests le verraient.

Identifiants de test assemblés à l'exécution, pour qu'aucun scanner de secrets ne les prenne
pour de vrais.
"""

import copy
import json
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import boto3
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from clearsoc_connectors.aws import AwsConnector
from clearsoc_connectors.base import ConnectorContext
from clearsoc_connectors.ingest import SourceRef
from github_support import FakeTime

FIXTURES = Path(__file__).parent / "fixtures" / "aws"
NOW = datetime(2026, 11, 21, 8, 0, tzinfo=UTC)
REGION = "eu-west-3"
GLOBAL_REGION = "us-east-1"
DETECTOR = "6ac4f1e2b7d94c0a8e5f3b2d1c0a9e87"

# La clé du connecteur lui-même (lecture seule), factice.
ACCESS_KEY_ID = "AKIA" + "TESTONLY" + "00000001"
SECRET_ACCESS_KEY = "T3stOnly" * 5


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def sts(kind: str = "user") -> dict[str, Any]:
    return dict(fixture("sts.json")[kind])


def findings() -> list[dict[str, Any]]:
    return list(fixture("guardduty_findings.json"))


def _with_datetimes(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Comme boto3 les rend : `EventTime` est un `datetime`."""
    events = copy.deepcopy(events)
    for item in events:
        item["EventTime"] = datetime.fromisoformat(item["EventTime"])
    return events


def cloudtrail_events() -> list[dict[str, Any]]:
    """Événements de la région de la source (eu-west-3)."""
    return _with_datetimes(fixture("cloudtrail_events.json"))


def global_events() -> list[dict[str, Any]]:
    """Événements de services globaux (IAM), enregistrés en us-east-1."""
    return _with_datetimes(fixture("cloudtrail_global_events.json"))


def by_event_source(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Réponse de LookupEvents en us-east-1 : les événements globaux de la source demandée."""
    wanted = {a["AttributeValue"] for a in kwargs.get("LookupAttributes", [])}
    return {"Events": [e for e in global_events() if e["EventSource"] in wanted]}


def client_error(
    code: str, status: int = 400, message: str = "détail renvoyé par AWS"
) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": message},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        "Operation",
    )


Reply = dict[str, Any] | Exception | Callable[[dict[str, Any]], dict[str, Any]]


class FakeAws:
    """Faux AWS : par (service, opération) une file de réponses ; la dernière se répète."""

    def __init__(self, region: str = REGION) -> None:
        self.region = region
        self.replies: dict[tuple[str, str], deque[Reply]] = defaultdict(deque)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.endpoints: dict[str, str] = {}

    def on(self, service: str, operation: str, *replies: Reply) -> "FakeAws":
        self.replies[(service, operation)] = deque(replies)
        return self

    def label(self, service: str, region: str) -> str:
        return service if region == self.region else f"{service}@{region}"

    def client(self, service: str, region: str) -> Any:
        fake = self
        label = self.label(service, region)

        class Client:
            meta = SimpleNamespace(
                endpoint_url=fake.endpoints.get(label, f"https://{service}.{region}.amazonaws.com"),
                region_name=region,
            )

            def __getattr__(self, operation: str) -> Callable[..., Any]:
                def call(**kwargs: Any) -> Any:
                    fake.calls.append((label, operation, kwargs))
                    queue = fake.replies.get((label, operation))
                    if not queue:
                        raise AssertionError(f"appel non prévu : {label}.{operation}")
                    reply = queue.popleft() if len(queue) > 1 else queue[0]
                    if isinstance(reply, Exception):
                        raise reply
                    if callable(reply):
                        return reply(kwargs)
                    return copy.deepcopy(reply)

                return call

        return Client()

    def operations(self) -> list[str]:
        return [f"{service}.{operation}" for service, operation, _ in self.calls]

    def kwargs(self, operation: str, service: str | None = None) -> list[dict[str, Any]]:
        """Paramètres des appels à `operation`, d'un client précis si `service` est donné."""
        return [k for s, op, k in self.calls if op == operation and service in (None, s)]


def standard_aws(region: str = REGION) -> FakeAws:
    """GuardDuty activé (un détecteur, 4 findings), CloudTrail lisible (4 événements dans la
    région) et, en us-east-1, 3 événements de services globaux (dont une lecture)."""
    items = findings()
    fake = (
        FakeAws(region)
        .on("sts", "get_caller_identity", sts())
        .on("guardduty", "list_detectors", {"DetectorIds": [DETECTOR]})
        .on("guardduty", "list_findings", {"FindingIds": [f["Id"] for f in items]})
        .on("guardduty", "get_findings", {"Findings": items})
        .on("cloudtrail", "lookup_events", {"Events": cloudtrail_events()})
    )
    if region != "us-east-1":
        fake.on("cloudtrail@us-east-1", "lookup_events", by_event_source)
    return fake


class MemoryAwsConnector(AwsConnector):
    """Le vrai connecteur, mais l'état de la source est gardé en mémoire (pas de base)."""

    def __init__(self, context: ConnectorContext, clients: Callable[[str], Any]) -> None:
        super().__init__(context, clients=clients)
        self.updates: list[dict[str, Any]] = []

    async def _update_source(self, **values: Any) -> None:
        self.updates.append(values)


def credentials(**changes: str) -> dict[str, str]:
    return {
        "access_key_id": ACCESS_KEY_ID,
        "secret_access_key": SECRET_ACCESS_KEY,
        "region": REGION,
        **changes,
    }


def memory_connector(
    fake: FakeAws | None = None,
    *,
    clients: Callable[[str, str], Any] | None = None,
    salt: str | None = "s" * 64,
    sync_state: dict[str, Any] | None = None,
    **changes: str,
) -> MemoryAwsConnector:
    time = FakeTime()
    context = ConnectorContext(
        source=SourceRef(uuid.uuid4(), uuid.uuid4()),
        sessions=None,  # type: ignore[arg-type]
        redis=None,  # type: ignore[arg-type]
        credentials=credentials(**changes),
        entity_salt=salt,
        sync_state=dict(sync_state or {}),
        clock=lambda: NOW,
        monotonic=time.monotonic,
        sleep=time.sleep,
        jitter=lambda: 1.0,
    )
    factory = clients or (fake or standard_aws(changes.get("region", REGION))).client
    connector = MemoryAwsConnector(context, factory)
    connector.fake_time = time  # type: ignore[attr-defined]
    return connector


# --- Vrais clients boto3 derrière le Stubber de botocore --------------------------------------


def real_client(service: str, region: str = REGION, **kwargs: Any) -> Any:
    """Un vrai client boto3 (aucun appel réseau tant qu'il est stubbé)."""
    session = boto3.session.Session(
        aws_access_key_id=ACCESS_KEY_ID,
        aws_secret_access_key=SECRET_ACCESS_KEY,
        region_name=region,
    )
    return session.client(service, **kwargs)


class StubbedAws:
    """Un client réel par service (et CloudTrail en us-east-1), chacun avec son `Stubber`."""

    def __init__(self) -> None:
        self.clients = {s: real_client(s) for s in ("sts", "guardduty", "cloudtrail")}
        self.clients["cloudtrail@us-east-1"] = real_client("cloudtrail", "us-east-1")
        self.stubbers = {s: Stubber(c) for s, c in self.clients.items()}
        for stubber in self.stubbers.values():
            stubber.activate()

    def client(self, service: str, region: str) -> Any:
        return self.clients[service if region == REGION else f"{service}@{region}"]

    def assert_done(self) -> None:
        for stubber in self.stubbers.values():
            stubber.assert_no_pending_responses()
