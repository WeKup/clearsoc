"""Connecteur AWS : appels aux API, erreurs, services désactivés, pagination, sécurité.

Aucun appel réseau : `FakeAws` (faux clients) pour les cas d'erreur et les réponses malformées,
`StubbedAws` (vrais clients boto3 derrière le `Stubber` de botocore) pour vérifier les
paramètres envoyés contre le modèle officiel des services.

Ce qui est vérifié :
- identité par STS `GetCallerIdentity`, clé du compte root refusée ;
- région en liste blanche, aucun endpoint fourni par l'utilisateur ni par l'environnement
  (`AWS_ENDPOINT_URL*`) : les clients visent les endpoints officiels, vérifiés ;
- délais bornés, aucune reprise cachée dans botocore, pages bornées, reprise sur limitation
  de débit (CloudTrail LookupEvents : 2 requêtes par seconde) ;
- GuardDuty non activé : la source reste en ligne avec un message, CloudTrail continue ;
- le secret n'apparaît nulle part (logs DEBUG de botocore compris, sur une vraie requête
  signée), l'identifiant de clé complet non plus dans les logs du produit.
"""

import json
import logging
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import (
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

from aws_support import (
    ACCESS_KEY_ID,
    DETECTOR,
    GLOBAL_REGION,
    NOW,
    REGION,
    SECRET_ACCESS_KEY,
    FakeAws,
    StubbedAws,
    client_error,
    cloudtrail_events,
    findings,
    global_events,
    memory_connector,
    real_client,
    standard_aws,
    sts,
)
from clearsoc_connectors import aws
from clearsoc_connectors.aws import (
    CLIENT_CONFIG,
    CLOUDTRAIL_FORBIDDEN,
    CREDENTIALS_REJECTED,
    CREDENTIALS_UNREADABLE,
    GLOBAL_EVENT_SOURCES,
    GLOBAL_EVENTS_FORBIDDEN,
    GUARDDUTY_DISABLED,
    GUARDDUTY_FORBIDDEN,
    MALFORMED_RESPONSE,
    RATE_LIMITED,
    REGION_NOT_ENABLED,
    ROOT_KEY_REFUSED,
    UNREACHABLE,
    AwsConnector,
    AwsCredentials,
    Feed,
    InvalidAwsCredentials,
)
from clearsoc_connectors.base import ConnectorError, PermanentError, TransientError
from clearsoc_connectors.registry import check_connector, connector_class, describe_connectors
from clearsoc_shared.enums import Service
from clearsoc_shared.regions import AWS_REGIONS
from github_support import walk

SINCE = NOW - timedelta(days=90)
POLICY_FILE = Path(__file__).resolve().parents[3] / "docs" / "aws-iam-policy.json"
POLICY = json.loads(POLICY_FILE.read_text(encoding="utf-8"))


def _records(pages: list[Any]) -> list[Any]:
    return [r for page in pages for r in page.records]


def _features(connector: Any) -> dict[str, Any]:
    return dict(connector.context.sync_state.get("features") or {})


async def _connected(fake: FakeAws | None = None, **kwargs: Any) -> Any:
    connector = memory_connector(fake, **kwargs)
    await connector.connect()
    return connector


# --- Registre, permissions et politique IAM ---------------------------------------------------


def test_registry_accepts_the_connector_and_publishes_its_permissions() -> None:
    check_connector(AwsConnector)
    assert connector_class("aws") is AwsConnector
    info = next(i for i in describe_connectors() if i.service is Service.AWS)
    assert info.available is True
    assert info.backfill_days == 90
    assert [p.name for p in info.permissions] == [
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings",
        "cloudtrail:LookupEvents",
    ]


def test_the_documented_iam_policy_is_read_only_and_exactly_the_permissions() -> None:
    actions = sorted(a for s in POLICY["Statement"] for a in s["Action"])
    assert actions == sorted(p.name for p in AwsConnector.REQUIRED_PERMISSIONS)
    assert all(s["Effect"] == "Allow" for s in POLICY["Statement"])
    assert not [a for a in actions if "*" in a]
    readonly = ("List", "Get", "Describe", "Lookup")
    assert all(a.split(":", 1)[1].startswith(readonly) for a in actions)


async def test_the_policy_covers_exactly_the_calls_the_connector_makes() -> None:
    fake = standard_aws()
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    await connector.validate_permissions()
    called = {
        aws.IAM_ACTIONS[op]
        for op in {f"{s.split('@')[0]}.{o}" for s, o, _ in fake.calls}
        if op != "sts.get_caller_identity"  # STS GetCallerIdentity ne demande aucune permission
    }
    assert called == {p.name for p in AwsConnector.REQUIRED_PERMISSIONS}


def test_client_side_rate_limit_respects_cloudtrail_lookup_events() -> None:
    # LookupEvents : 2 requêtes par seconde par compte et par région (us-east-1 compris).
    rule = AwsConnector.RATE_LIMIT
    assert rule.max_calls / rule.per_seconds <= 1


# --- Credentials --------------------------------------------------------------------------------


def test_credentials_are_parsed_and_the_secret_is_never_shown() -> None:
    parsed = AwsCredentials.parse(
        {"access_key_id": ACCESS_KEY_ID, "secret_access_key": SECRET_ACCESS_KEY, "region": REGION}
    )
    assert parsed.region == REGION
    for shown in (repr(parsed), str(parsed)):
        assert SECRET_ACCESS_KEY not in shown
        assert ACCESS_KEY_ID not in shown
    assert parsed.masked_key == ACCESS_KEY_ID[:4] + "••••" + ACCESS_KEY_ID[-4:]


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"access_key_id": "ASIA" + "TESTONLY" + "00000001"}, "access_key_id"),  # temporaire
        ({"access_key_id": "akia" + "testonly" + "00000001"}, "access_key_id"),
        ({"access_key_id": "AKIA" + "SHORT"}, "access_key_id"),
        ({"access_key_id": ACCESS_KEY_ID + "\n"}, "access_key_id"),
        ({"secret_access_key": "trop-court"}, "secret_access_key"),
        ({"secret_access_key": SECRET_ACCESS_KEY + "\r\nX: y"}, "secret_access_key"),
        ({"region": "eu-west-99"}, "region"),
        ({"region": "https://evil.example"}, "region"),
        ({"region": "localhost"}, "region"),
        ({"region": "eu-west-3\n"}, "region"),
        ({"region": "cn-north-1"}, "region"),  # partition chinoise : autres endpoints
        ({"region": "us-gov-west-1"}, "region"),
        ({"region": ""}, "region"),
    ],
)
def test_invalid_credentials_are_refused_without_echoing_them(
    changes: dict[str, str], field: str
) -> None:
    raw = {
        "access_key_id": ACCESS_KEY_ID,
        "secret_access_key": SECRET_ACCESS_KEY,
        "region": REGION,
        **changes,
    }
    with pytest.raises(InvalidAwsCredentials) as caught:
        AwsCredentials.parse(raw)
    assert caught.value.field == field
    assert SECRET_ACCESS_KEY not in str(caught.value)


def test_region_allowlist_is_the_commercial_partition() -> None:
    assert "eu-west-3" in AWS_REGIONS
    assert "us-east-1" in AWS_REGIONS
    assert all(r.count("-") == 2 for r in AWS_REGIONS)
    assert not [r for r in AWS_REGIONS if r.startswith(("cn-", "us-gov-", "us-iso"))]


async def test_unreadable_credentials_put_the_source_in_error() -> None:
    connector = memory_connector(region="moon-1")
    with pytest.raises(PermanentError) as caught:
        await connector.connect()
    assert caught.value.user_message == CREDENTIALS_UNREADABLE


# --- Clients : endpoints officiels, délais, aucune reprise cachée ------------------------------


@pytest.mark.parametrize(
    ("key", "service", "region"),
    [
        ("sts", "sts", REGION),
        ("guardduty", "guardduty", REGION),
        ("cloudtrail", "cloudtrail", REGION),
        ("cloudtrail-global", "cloudtrail", GLOBAL_REGION),
    ],
)
async def test_clients_use_the_official_endpoint_even_if_the_environment_says_otherwise(
    key: str, service: str, region: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://evil.example")
    monkeypatch.setenv(f"AWS_ENDPOINT_URL_{service.upper()}", "https://evil.example")
    monkeypatch.setenv("AWS_USE_FIPS_ENDPOINT", "true")
    connector = memory_connector(clients=None)
    connector.use_clients(None)  # les vrais clients boto3
    await connector.connect()
    client = connector._clients[key]
    assert client.meta.endpoint_url == f"https://{service}.{region}.amazonaws.com"
    config = client.meta.config
    assert config.connect_timeout <= 10
    assert config.read_timeout <= 30
    # botocore range `max_attempts` sous `total_max_attempts` : une seule tentative, les
    # reprises sont celles du socle.
    assert config.retries.get("total_max_attempts", config.retries.get("max_attempts")) == 1
    await connector.disconnect()


@pytest.mark.parametrize(
    ("label", "url"),
    [
        ("guardduty", "https://guardduty.evil.example"),
        ("cloudtrail@us-east-1", "https://cloudtrail.eu-west-3.amazonaws.com"),
    ],
)
async def test_a_client_pointing_elsewhere_is_refused(label: str, url: str) -> None:
    fake = standard_aws()
    fake.endpoints[label] = url
    connector = memory_connector(fake)
    with pytest.raises(PermanentError):
        await connector.connect()
    assert fake.calls == []


def test_the_client_config_never_reads_endpoints_from_the_configuration() -> None:
    assert CLIENT_CONFIG.ignore_configured_endpoint_urls is True
    assert CLIENT_CONFIG.use_fips_endpoint is False
    assert CLIENT_CONFIG.use_dualstack_endpoint is False
    assert CLIENT_CONFIG.proxies == {}


@pytest.mark.parametrize("variable", ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"])
async def test_proxy_variables_are_ignored_like_for_github(
    variable: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Comme `trust_env=False` pour GitHub : ni proxy ni certificats tirés de l'environnement.
    Un proxy d'entreprise sera un réglage explicite, plus tard, commun à tous les connecteurs."""
    monkeypatch.setenv(variable, "http://evil.example:3128")
    monkeypatch.setenv("AWS_CA_BUNDLE", "/chemin/inexistant/ca.pem")
    connector = memory_connector(clients=None)
    connector.use_clients(None)
    await connector.connect()
    for key, client in connector._clients.items():
        session = client._endpoint.http_session
        url = client.meta.endpoint_url
        assert not session._proxy_config.proxy_url_for(url), key
        assert session._verify is True, key  # le magasin de certificats par défaut
    await connector.disconnect()


# --- Identité ------------------------------------------------------------------------------------


async def test_identity_is_checked_first() -> None:
    fake = standard_aws()
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert fake.operations()[0] == "sts.get_caller_identity"


async def test_a_root_access_key_is_refused_and_nothing_is_read() -> None:
    fake = standard_aws().on("sts", "get_caller_identity", sts("root"))
    connector = await _connected(fake)
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == ROOT_KEY_REFUSED
    assert "root" in ROOT_KEY_REFUSED
    assert fake.operations() == ["sts.get_caller_identity"]
    report = await connector.validate_permissions()
    assert report.ok is False
    assert report.message == ROOT_KEY_REFUSED


@pytest.mark.parametrize(
    "code",
    [
        "InvalidClientTokenId",
        "SignatureDoesNotMatch",
        "ExpiredToken",
        "UnrecognizedClientException",
    ],
)
async def test_invalid_or_revoked_keys_are_a_permanent_error(code: str) -> None:
    fake = standard_aws().on("sts", "get_caller_identity", client_error(code, 403))
    connector = await _connected(fake)
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == CREDENTIALS_REJECTED
    assert "détail renvoyé par AWS" not in caught.value.user_message


@pytest.mark.parametrize("arn", ["", "pas un arn", "arn:aws:iam::12:user/x", 42, None])
async def test_a_malformed_identity_is_not_trusted(arn: object) -> None:
    fake = standard_aws().on("sts", "get_caller_identity", {"Account": "412958307716", "Arn": arn})
    connector = await _connected(fake)
    with pytest.raises(ConnectorError):
        await walk(connector, since=SINCE, backfill=True)
    assert fake.operations() == ["sts.get_caller_identity"] * len(fake.calls)


# --- Flux et services désactivés ----------------------------------------------------------------


async def test_backfill_reads_every_finding_and_every_event() -> None:
    fake = standard_aws()
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert [r.event_type for r in records] == [
        "aws.guardduty_finding.updated",
        "aws.guardduty_finding.created",
        "aws.guardduty_finding.created",
        "aws.guardduty_finding.updated",
        "aws.cloudtrail_event.api_call",
        "aws.cloudtrail_event.console_login",
        "aws.cloudtrail_event.console_login",
        "aws.cloudtrail_event.api_call_failed",
        # Événements globaux (IAM), lus en us-east-1 ; la lecture GetUser est écartée.
        "aws.cloudtrail_event.api_call",
        "aws.cloudtrail_event.api_call",
    ]
    assert all(entry["available"] for entry in _features(connector).values())


async def test_guardduty_not_enabled_keeps_the_source_online_and_reads_cloudtrail() -> None:
    fake = standard_aws().on("guardduty", "list_detectors", {"DetectorIds": []})
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert {r.event_type.split(".")[1] for r in records} == {"cloudtrail_event"}
    assert _features(connector)[Feed.GUARDDUTY] == {
        "available": False,
        "message": GUARDDUTY_DISABLED,
    }
    assert GUARDDUTY_DISABLED.startswith("GuardDuty n'est pas activé dans cette région")
    assert "guardduty.list_findings" not in fake.operations()


async def test_a_detector_removed_mid_sync_is_reported_as_disabled() -> None:
    fake = standard_aws().on("guardduty", "list_findings", client_error("BadRequestException"))
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert _features(connector)[Feed.GUARDDUTY]["message"] == GUARDDUTY_DISABLED


async def test_guardduty_access_denied_is_an_actionable_error() -> None:
    fake = standard_aws().on(
        "guardduty", "list_detectors", client_error("AccessDeniedException", 403)
    )
    connector = await _connected(fake)
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == GUARDDUTY_FORBIDDEN
    assert "guardduty:ListDetectors" in GUARDDUTY_FORBIDDEN


async def test_cloudtrail_access_denied_keeps_guardduty_and_shows_a_notice() -> None:
    denied = client_error("AccessDeniedException", 400)
    fake = (
        standard_aws()
        .on("cloudtrail", "lookup_events", denied)
        .on("cloudtrail@us-east-1", "lookup_events", denied)
    )
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert {r.event_type.split(".")[1] for r in records} == {"guardduty_finding"}
    assert _features(connector)[Feed.CLOUDTRAIL] == {
        "available": False,
        "message": CLOUDTRAIL_FORBIDDEN,
    }


async def test_a_region_not_enabled_for_the_account_is_an_error() -> None:
    fake = standard_aws().on("sts", "get_caller_identity", client_error("OptInRequired", 403))
    connector = await _connected(fake)
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == REGION_NOT_ENABLED


# --- Paramètres envoyés (vérifiés contre le modèle officiel par le Stubber) ---------------------


async def test_requests_match_the_official_api_models() -> None:
    stubbed = StubbedAws()
    items = findings()
    since_ms = int(SINCE.timestamp() * 1000)
    stubbed.stubbers["sts"].add_response("get_caller_identity", sts(), {})
    stubbed.stubbers["guardduty"].add_response(
        "list_detectors", {"DetectorIds": [DETECTOR]}, {"MaxResults": 50}
    )
    stubbed.stubbers["guardduty"].add_response(
        "list_findings",
        {"FindingIds": [f["Id"] for f in items]},
        {
            "DetectorId": DETECTOR,
            "FindingCriteria": {
                "Criterion": {
                    "updatedAt": {"GreaterThanOrEqual": since_ms},
                    "service.archived": {"Equals": ["false"]},
                }
            },
            "SortCriteria": {"AttributeName": "updatedAt", "OrderBy": "DESC"},
            "MaxResults": 50,
        },
    )
    stubbed.stubbers["guardduty"].add_response(
        "get_findings",
        {"Findings": items},
        {"DetectorId": DETECTOR, "FindingIds": [f["Id"] for f in items]},
    )
    stubbed.stubbers["cloudtrail"].add_response(
        "lookup_events",
        {"Events": cloudtrail_events()},
        {
            "LookupAttributes": [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
            "StartTime": SINCE,
            "EndTime": NOW,
            "MaxResults": 50,
        },
    )
    for source in GLOBAL_EVENT_SOURCES:
        stubbed.stubbers["cloudtrail@us-east-1"].add_response(
            "lookup_events",
            {"Events": [e for e in global_events() if e["EventSource"] == source]},
            {
                "LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": source}],
                "StartTime": SINCE,
                "EndTime": NOW,
                "MaxResults": 50,
            },
        )
    connector = memory_connector(clients=stubbed.client)
    await connector.connect()
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert len(records) == 10
    stubbed.assert_done()


# --- Pagination ----------------------------------------------------------------------------------


async def test_guardduty_pagination_follows_the_token() -> None:
    items = findings()
    fake = (
        standard_aws()
        .on(
            "guardduty",
            "list_findings",
            {"FindingIds": [items[0]["Id"]], "NextToken": "dG9rZW4tMQ=="},
            {"FindingIds": [items[1]["Id"]]},
        )
        .on("guardduty", "get_findings", {"Findings": [items[0]]}, {"Findings": [items[1]]})
    )
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    tokens = [k.get("NextToken") for k in fake.kwargs("list_findings")]
    assert tokens == [None, "dG9rZW4tMQ=="]


async def test_cloudtrail_pagination_keeps_the_same_window() -> None:
    events = cloudtrail_events()
    fake = standard_aws().on(
        "cloudtrail",
        "lookup_events",
        {"Events": events[:2], "NextToken": "Y3QtMg=="},
        {"Events": events[2:]},
    )
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    calls = fake.kwargs("lookup_events", "cloudtrail")
    assert [c.get("NextToken") for c in calls] == [None, "Y3QtMg=="]
    assert calls[0]["StartTime"] == calls[1]["StartTime"] == SINCE
    assert calls[0]["EndTime"] == calls[1]["EndTime"] == NOW
    assert len([r for r in records if "cloudtrail" in r.event_type]) == 6


async def test_pagination_is_bounded_per_feed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aws, "MAX_PAGES_PER_FEED", 3)
    fake = standard_aws().on(
        "cloudtrail", "lookup_events", {"Events": cloudtrail_events()[:1], "NextToken": "bW9yZQ=="}
    )
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert len(fake.kwargs("lookup_events", "cloudtrail")) == 3


@pytest.mark.parametrize("token", ["a" * 10_000, "tok\nen", "tok en", "", 42])
async def test_a_hostile_next_token_ends_the_feed(token: object) -> None:
    fake = standard_aws().on(
        "cloudtrail", "lookup_events", {"Events": cloudtrail_events(), "NextToken": token}
    )
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert len(fake.kwargs("lookup_events", "cloudtrail")) == 1


@pytest.mark.parametrize(
    "cursor",
    [
        "pas du json",
        json.dumps({"feed": "s3"}),
        json.dumps({"feed": "guardduty", "detector": "../../etc"}),
        json.dumps({"feed": "cloudtrail", "until": "hier"}),
        json.dumps({"feed": "cloudtrail", "token": "a" * 10_000}),
        json.dumps({"feed": "guardduty", "pages": -1}),
    ],
)
async def test_a_corrupted_cursor_restarts_cleanly(cursor: str) -> None:
    fake = standard_aws()
    connector = await _connected(fake)
    await connector.fetch_page(since=SINCE, cursor=cursor, backfill=True)
    assert fake.operations() == ["sts.get_caller_identity"]


async def test_poll_reads_only_since_the_last_poll() -> None:
    since = NOW - timedelta(minutes=5)
    fake = standard_aws()
    connector = await _connected(fake)
    await walk(connector, since=since, backfill=False)
    criterion = fake.kwargs("list_findings")[0]["FindingCriteria"]["Criterion"]
    assert criterion["updatedAt"] == {"GreaterThanOrEqual": int(since.timestamp() * 1000)}
    assert fake.kwargs("lookup_events", "cloudtrail")[0]["StartTime"] == since
    assert fake.kwargs("lookup_events", "cloudtrail@us-east-1")[0]["StartTime"] == since


# --- Limitation de débit, erreurs réseau, réponses malformées ------------------------------------


@pytest.mark.parametrize(
    "code",
    ["ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded"],
)
async def test_throttling_is_retried_with_backoff(code: str) -> None:
    fake = standard_aws().on(
        "cloudtrail", "lookup_events", client_error(code), {"Events": cloudtrail_events()}
    )
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert len(records) == 10
    assert connector.fake_time.sleeps
    assert connector.fake_time.sleeps[0] >= 1


async def test_persistent_throttling_ends_with_a_clear_message() -> None:
    fake = standard_aws().on("cloudtrail", "lookup_events", client_error("ThrottlingException"))
    connector = await _connected(fake)
    with pytest.raises(TransientError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == RATE_LIMITED


@pytest.mark.parametrize(
    "error",
    [
        client_error("InternalFailure", 500),
        client_error("ServiceUnavailable", 503),
        EndpointConnectionError(endpoint_url="https://sts.eu-west-3.amazonaws.com"),
        ConnectTimeoutError(endpoint_url="https://sts.eu-west-3.amazonaws.com"),
        ReadTimeoutError(endpoint_url="https://sts.eu-west-3.amazonaws.com"),
    ],
)
async def test_network_and_server_failures_are_transient(error: Exception) -> None:
    fake = standard_aws().on("sts", "get_caller_identity", error)
    connector = await _connected(fake)
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(since=SINCE, cursor=None, backfill=True)
    assert caught.value.user_message == UNREACHABLE


@pytest.mark.parametrize(
    ("service", "operation", "reply"),
    [
        ("guardduty", "list_detectors", {"DetectorIds": "x"}),
        ("guardduty", "list_detectors", {"DetectorIds": ["../../etc"]}),
        ("guardduty", "list_findings", {"FindingIds": [{"a": 1}]}),
        ("guardduty", "list_findings", {"FindingIds": ["a"] * 51}),
        ("guardduty", "get_findings", {"Findings": "x"}),
        ("guardduty", "get_findings", {"Findings": [{}] * 51}),
        ("cloudtrail", "lookup_events", {"Events": {"a": 1}}),
        ("cloudtrail", "lookup_events", {"Events": [{}] * 51}),
        ("cloudtrail", "lookup_events", "pas un objet"),
    ],
)
async def test_malformed_responses_are_transient_errors(
    service: str, operation: str, reply: Any
) -> None:
    fake = standard_aws().on(service, operation, lambda _: reply)
    connector = await _connected(fake)
    with pytest.raises(TransientError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == MALFORMED_RESPONSE


async def test_a_malformed_element_is_kept_for_rejection_not_fatal() -> None:
    fake = standard_aws().on("guardduty", "get_findings", {"Findings": ["pas un objet", 42]})
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    malformed = [r for r in records if r.event_type == "aws.malformed"]
    assert len(malformed) == 2
    for record in malformed:
        with pytest.raises(ValueError, match=r".+"):
            connector.normalize(record)


# --- Le secret ne sort jamais -------------------------------------------------------------------


async def test_the_secret_never_appears_in_logs_errors_or_state(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    scenarios = [
        standard_aws(),
        standard_aws().on("sts", "get_caller_identity", client_error("InvalidClientTokenId", 403)),
        standard_aws().on("sts", "get_caller_identity", sts("root")),
        standard_aws().on("guardduty", "list_detectors", {"DetectorIds": []}),
        standard_aws().on("cloudtrail", "lookup_events", client_error("ThrottlingException")),
        standard_aws().on("guardduty", "get_findings", lambda _: {"Findings": "x"}),
    ]
    messages: list[str] = []
    for fake in scenarios:
        connector = await _connected(fake)
        try:
            await walk(connector, since=SINCE, backfill=True)
        except ConnectorError as exc:
            messages += [exc.user_message, str(exc), repr(exc)]
        messages += [
            repr(connector.context),
            repr(connector),
            json.dumps(connector.updates, default=str),
        ]
        await connector.disconnect()
    everything = caplog.text + "\n".join(messages)
    assert SECRET_ACCESS_KEY not in everything
    assert ACCESS_KEY_ID not in everything


class _Raw:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def stream(self, **_: Any) -> Any:
        yield self.body


_STS_XML = (
    b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
    b"<GetCallerIdentityResult><Arn>arn:aws:iam::412958307716:user/clearsoc-readonly</Arn>"
    b"<UserId>AIDAJQABLZS4A3QDU576Q</UserId><Account>412958307716</Account>"
    b"</GetCallerIdentityResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>"
    b"</GetCallerIdentityResponse>"
)


async def _signed_identity_check(caplog: pytest.LogCaptureFixture) -> dict[str, Any]:
    """Une VRAIE requête STS signée par botocore, interceptée juste avant l'envoi."""
    seen: dict[str, Any] = {}

    def factory(service: str, region: str) -> Any:
        client = real_client(service, region)

        def before_send(request: Any, **_: Any) -> AWSResponse:
            seen["authorization"] = request.headers.get("Authorization")
            return AWSResponse(request.url, 200, {"Content-Type": "text/xml"}, _Raw(_STS_XML))

        client.meta.events.register("before-send", before_send)
        return client

    connector = memory_connector(clients=factory)
    await connector.connect()
    await connector.fetch_page(since=SINCE, cursor=None, backfill=True)
    await connector.disconnect()
    return seen


async def test_a_real_signed_request_never_logs_the_secret_even_at_botocore_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    for name in ("botocore", "boto3", "urllib3"):
        caplog.set_level(logging.DEBUG, logger=name)
    seen = await _signed_identity_check(caplog)
    assert ACCESS_KEY_ID.encode() in (seen["authorization"] or b"")  # la requête est bien signée
    assert "Calculating signature" in caplog.text or "Signature" in caplog.text
    assert SECRET_ACCESS_KEY not in caplog.text


async def test_with_the_product_logging_the_full_key_id_is_not_logged_either(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """botocore écrit l'en-tête Authorization (avec l'identifiant de clé) en DEBUG : le
    connecteur fixe ses loggers au niveau WARNING, même quand la racine est en DEBUG."""
    caplog.set_level(logging.DEBUG)
    await _signed_identity_check(caplog)
    assert ACCESS_KEY_ID not in caplog.text
    assert SECRET_ACCESS_KEY not in caplog.text
    for name in ("botocore", "boto3", "urllib3"):
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING


async def test_clients_are_dropped_after_disconnect() -> None:
    connector = await _connected()
    await connector.disconnect()
    assert connector._clients == {}
    assert connector._credentials is None


# --- Événements de services globaux : lus en us-east-1 par la même source ---------------------


async def test_a_regional_source_reads_global_events_in_us_east_1() -> None:
    fake = standard_aws()  # source eu-west-3
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    calls = fake.kwargs("lookup_events", "cloudtrail@us-east-1")
    # Une lecture par service global, filtrée par `EventSource` (LookupEvents n'accepte qu'un
    # attribut) : jamais tout l'historique de us-east-1.
    assert [c["LookupAttributes"] for c in calls] == [
        [{"AttributeKey": "EventSource", "AttributeValue": s}] for s in GLOBAL_EVENT_SOURCES
    ]
    created = [r for r in records if r.payload.get("EventName") == "CreateUser"]
    assert len(created) == 1
    assert created[0].payload["detail"]["awsRegion"] == "us-east-1"
    # Seules les écritures sont gardées, comme dans la région de la source.
    assert not [r for r in records if r.payload.get("EventName") == "GetUser"]


async def test_global_events_are_not_read_twice_when_the_source_is_in_us_east_1() -> None:
    fake = standard_aws("us-east-1")
    connector = await _connected(fake, region="us-east-1")
    await walk(connector, since=SINCE, backfill=True)
    assert "cloudtrail-global" not in connector._clients
    assert fake.kwargs("lookup_events", "cloudtrail@us-east-1") == []
    # La lecture régionale de us-east-1 couvre déjà les services globaux.
    assert len(fake.kwargs("lookup_events", "cloudtrail")) == 1


async def test_global_events_use_the_same_iam_policy() -> None:
    fake = standard_aws()
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    labels = {s for s, _, _ in fake.calls}
    assert "cloudtrail@us-east-1" in labels
    assert {aws.IAM_ACTIONS[f"{s.split('@')[0]}.{o}"] for s, o, _ in fake.calls} <= {
        "sts:GetCallerIdentity",
        *(p.name for p in AwsConnector.REQUIRED_PERMISSIONS),
    }


async def test_global_events_pagination_follows_each_source() -> None:
    events = global_events()

    def paged(kwargs: dict[str, Any]) -> dict[str, Any]:
        source = kwargs["LookupAttributes"][0]["AttributeValue"]
        if source != "iam.amazonaws.com":
            return {"Events": []}
        if kwargs.get("NextToken") == "aWFtLTI=":
            return {"Events": events[1:]}
        return {"Events": events[:1], "NextToken": "aWFtLTI="}

    fake = standard_aws().on("cloudtrail@us-east-1", "lookup_events", paged)
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    iam = [
        c
        for c in fake.kwargs("lookup_events", "cloudtrail@us-east-1")
        if c["LookupAttributes"][0]["AttributeValue"] == "iam.amazonaws.com"
    ]
    assert [c.get("NextToken") for c in iam] == [None, "aWFtLTI="]
    assert {c["EndTime"] for c in iam} == {NOW}
    names = [r.payload.get("EventName") for r in records]
    assert names.count("CreateUser") == 1
    assert names.count("CreateAccessKey") == 1


async def test_global_events_denied_keep_the_rest_and_show_a_notice() -> None:
    fake = standard_aws().on(
        "cloudtrail@us-east-1", "lookup_events", client_error("AccessDeniedException", 400)
    )
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert len(records) == 8  # GuardDuty et CloudTrail de la région
    assert _features(connector)[Feed.CLOUDTRAIL_GLOBAL] == {
        "available": False,
        "message": GLOBAL_EVENTS_FORBIDDEN,
    }
    assert "us-east-1" in GLOBAL_EVENTS_FORBIDDEN
