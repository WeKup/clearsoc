"""Connecteur AWS : traduction en OCSF, un test par type d'événement, et contrat OCSF.

Les réponses viennent des fixtures (`fixtures/aws/`), passées par `raw_record` (ce que le
connecteur conserve d'un élément) puis `normalize`. Champs OCSF comparés EXACTEMENT.

Contrat (decisions.md, 3.1 et 3.2) :
- l'identifiant de clé d'accès complet (GuardDuty `AccessKeyDetails.AccessKeyId`, CloudTrail
  `userIdentity.accessKeyId`) passe par `protect_credential` AVANT tout masquage : masque 4 + 4
  pour l'affichage, empreinte salée pour la corrélation, et la valeur complète disparaît ;
- titres et messages en français, construits à partir des champs structurés ; jamais le
  `Title` ni la `Description` en anglais de GuardDuty ;
- une connexion à la console donne une Authentication (3002) avec son issue : le brute force
  se compte comme pour SSH ;
- la lecture massive d'objets S3 vient d'un finding GuardDuty (protection S3), jamais de
  CloudTrail LookupEvents (qui ne couvre pas les lectures d'objets).
"""

import json
import re
from typing import Any

import pytest

from aws_support import cloudtrail_events, findings, global_events
from clearsoc_agents.rules import classify
from clearsoc_connectors.aws import Feed, normalize_record, raw_record
from clearsoc_connectors.base import RawRecord
from clearsoc_shared.enums import Severity
from clearsoc_shared.fingerprint import credential_fingerprint
from clearsoc_shared.ocsf import OcsfEvent, check_raw_payload, parse_ocsf

SALT = "0123456789abcdef" * 4
KEY = "AKIAIOSFODNN7EXAMPLE"
OTHER_KEY = "AKIAI44QH8DHBEXAMPLE"  # même masque AKIA••••MPLE, autre clé
FINDINGS = findings()
EVENTS = cloudtrail_events()
GLOBAL = global_events()
ALL_ITEMS: list[tuple[Feed, dict[str, Any]]] = [
    *((Feed.GUARDDUTY, f) for f in FINDINGS),
    *((Feed.CLOUDTRAIL, e) for e in EVENTS),
    *((Feed.CLOUDTRAIL_GLOBAL, e) for e in GLOBAL),
]


def _normalized(
    feed: Feed, item: object, salt: str | None = SALT
) -> tuple[RawRecord, dict[str, Any]]:
    record = raw_record(feed, item, salt)
    return record, normalize_record(record).to_json_dict()


# --- GuardDuty --------------------------------------------------------------------------------


def test_s3_exfiltration_finding() -> None:
    record, event = _normalized(Feed.GUARDDUTY, FINDINGS[0])
    assert record.event_type == "aws.guardduty_finding.updated"
    assert event == {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 2,
        "severity_id": 4,
        "time": "2026-11-21T02:52:04Z",
        "count": 214,
        "start_time": "2026-11-21T02:49:10Z",
        "end_time": "2026-11-21T02:52:04Z",
        "message": (
            "GuardDuty signale une lecture anormale d'objets S3 sur le bucket acme-prod-uploads,"
            " par deploy-bot avec la clé AKIA••••MPLE, depuis 198.51.100.23."
        ),
        "metadata": {
            "service": "aws",
            "product": "GuardDuty",
            "original_event_id": "guardduty:4ac8e1b29f7d4c3a8e6f5d4c3b2a1908:214",
        },
        "actor": {
            "user": "deploy-bot",
            "credential_uid": "AKIA••••MPLE",
            "credential_fingerprint": credential_fingerprint(SALT, KEY),
        },
        "src_endpoint": {
            "ip": "198.51.100.23",
            "geo": {"country_code": "NL", "lat": 52.37, "lon": 4.9},
        },
        "resource": {
            "type": "s3-bucket",
            "name": "acme-prod-uploads",
            "uid": "arn:aws:s3:::acme-prod-uploads",
        },
        "finding": {
            "title": "Lecture anormale d'objets S3 (Exfiltration:S3/AnomalousBehavior)",
            "uid": "4ac8e1b29f7d4c3a8e6f5d4c3b2a1908",
            "types": ["exfiltration"],
            "cve_uids": [],
        },
    }


def test_api_call_from_a_threat_list_address() -> None:
    record, event = _normalized(Feed.GUARDDUTY, FINDINGS[1])
    assert record.event_type == "aws.guardduty_finding.created"
    assert (event["activity_id"], event["severity_id"]) == (1, 3)
    assert event["finding"]["title"] == (
        "Appel d'API depuis une adresse de la liste de menaces"
        " (UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom)"
    )
    assert event["resource"] == {"type": "iam-user", "name": "deploy-bot"}
    assert event["actor"]["credential_fingerprint"] == credential_fingerprint(SALT, KEY)
    assert "count" not in event  # une seule occurrence : pas d'agrégat


def test_bucket_opened_to_anonymous_access_is_a_public_exposure() -> None:
    _, event = _normalized(Feed.GUARDDUTY, FINDINGS[2])
    assert event["finding"]["types"] == ["public-exposure"]
    assert event["finding"]["title"] == (
        "Bucket S3 ouvert aux accès anonymes (Policy:S3/BucketAnonymousAccessGranted)"
    )
    assert event["resource"]["name"] == "acme-prod-exports"
    assert event["actor"]["credential_fingerprint"] == credential_fingerprint(SALT, OTHER_KEY)


def test_ssh_brute_force_on_an_instance() -> None:
    _, event = _normalized(Feed.GUARDDUTY, FINDINGS[3])
    assert event["severity_id"] == 2
    assert event["count"] == 412
    assert event["resource"] == {
        "type": "ec2-instance",
        "name": "i-0a1b2c3d4e5f60718",
        "uid": "i-0a1b2c3d4e5f60718",
    }
    assert event["src_endpoint"] == {
        "ip": "198.51.100.77",
        "geo": {"country_code": "BR", "lat": -23.55, "lon": -46.63},
    }
    assert "actor" not in event
    assert event["message"] == (
        "GuardDuty signale un brute force SSH sur l'instance i-0a1b2c3d4e5f60718,"
        " depuis 198.51.100.77."
    )


def test_an_unknown_finding_type_gets_a_french_title_from_its_purpose() -> None:
    item = dict(FINDINGS[1], Type="Backdoor:EC2/C&CActivity.B!DNS")
    _, event = _normalized(Feed.GUARDDUTY, item)
    assert event["finding"]["title"] == "Porte dérobée (Backdoor:EC2/C&CActivity.B!DNS)"


# --- CloudTrail -------------------------------------------------------------------------------


def test_api_call_made_with_an_access_key() -> None:
    record, event = _normalized(Feed.CLOUDTRAIL, EVENTS[0])
    assert record.event_type == "aws.cloudtrail_event.api_call"
    assert event == {
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 3,
        "severity_id": 1,
        "status_id": 1,
        "time": "2026-11-21T02:55:31Z",
        "message": (
            "CloudTrail : AuthorizeSecurityGroupIngress (ec2) par deploy-bot avec la clé"
            " AKIA••••MPLE, depuis 198.51.100.23."
        ),
        "metadata": {
            "service": "aws",
            "product": "CloudTrail",
            "original_event_id": "cloudtrail:3f1b9e2a-7c4d-4e8f-9a0b-1c2d3e4f5a6b",
        },
        "actor": {
            "user": "deploy-bot",
            "credential_uid": "AKIA••••MPLE",
            "credential_fingerprint": credential_fingerprint(SALT, KEY),
        },
        "src_endpoint": {"ip": "198.51.100.23"},
        "resource": {"type": "AWS::EC2::SecurityGroup", "name": "sg-0a1b2c3d4e5f60718"},
    }


def test_global_iam_call_read_in_us_east_1() -> None:
    record, event = _normalized(Feed.CLOUDTRAIL_GLOBAL, GLOBAL[0])
    assert record.event_type == "aws.cloudtrail_event.api_call"
    assert event == {
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 1,
        "severity_id": 1,
        "status_id": 1,
        "time": "2026-11-21T02:57:12Z",
        "message": (
            "CloudTrail : CreateUser (iam) par deploy-bot avec la clé AKIA••••MPLE,"
            " depuis 198.51.100.23."
        ),
        "metadata": {
            "service": "aws",
            "product": "CloudTrail",
            "original_event_id": "cloudtrail:9c8b7a6f-5e4d-4c3b-a291-807f6e5d4c3b",
        },
        "actor": {
            "user": "deploy-bot",
            "credential_uid": "AKIA••••MPLE",
            "credential_fingerprint": credential_fingerprint(SALT, KEY),
        },
        "src_endpoint": {"ip": "198.51.100.23"},
        "resource": {"type": "AWS::IAM::User", "name": "backdoor-admin"},
    }


def test_the_same_event_from_both_reads_has_the_same_identity() -> None:
    """Un événement renvoyé par la lecture régionale ET par la lecture us-east-1 donne le même
    `original_event_id` : la déduplication du Triage n'en garde qu'une alerte."""
    a = normalize_record(raw_record(Feed.CLOUDTRAIL, GLOBAL[0], SALT))
    b = normalize_record(raw_record(Feed.CLOUDTRAIL_GLOBAL, GLOBAL[0], SALT))
    assert a == b


def test_successful_console_login() -> None:
    record, event = _normalized(Feed.CLOUDTRAIL, EVENTS[1])
    assert record.event_type == "aws.cloudtrail_event.console_login"
    assert event == {
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "severity_id": 1,
        "status_id": 1,
        "time": "2026-11-21T02:31:07Z",
        "message": "Connexion à la console AWS réussie pour jdupont depuis 203.0.113.42.",
        "metadata": {
            "service": "aws",
            "product": "CloudTrail",
            "original_event_id": "cloudtrail:8d7c6b5a-4f3e-4d2c-b1a0-9f8e7d6c5b4a",
        },
        "actor": {"user": "jdupont"},
        "src_endpoint": {"ip": "203.0.113.42"},
    }


def test_failed_console_login_counts_as_an_authentication_failure() -> None:
    _, event = _normalized(Feed.CLOUDTRAIL, EVENTS[2])
    assert (event["class_uid"], event["status_id"]) == (3002, 2)
    assert event["message"] == (
        "Échec de connexion à la console AWS pour jdupont depuis 203.0.113.42."
    )


def test_refused_api_call() -> None:
    record, event = _normalized(Feed.CLOUDTRAIL, EVENTS[3])
    assert record.event_type == "aws.cloudtrail_event.api_call_failed"
    assert (event["activity_id"], event["status_id"]) == (4, 2)
    assert event["message"] == (
        "CloudTrail : DeleteTrail (cloudtrail) par deploy-bot avec la clé AKIA••••MPLE,"
        " depuis 198.51.100.23, refusé (AccessDenied)."
    )
    # Le message d'erreur d'AWS (qui cite un ARN et une politique) n'est pas repris.
    assert "not authorized" not in json.dumps(event)


def test_an_aws_service_address_is_not_an_ip() -> None:
    item = json.loads(json.dumps(EVENTS[0], default=str))
    inner = json.loads(item["CloudTrailEvent"])
    inner["sourceIPAddress"] = "s3.amazonaws.com"
    item["CloudTrailEvent"] = json.dumps(inner)
    item["EventTime"] = EVENTS[0]["EventTime"]
    _, event = _normalized(Feed.CLOUDTRAIL, item)
    assert "src_endpoint" not in event
    assert "ip" not in event["actor"]


# --- Classification par les vraies règles du Triage --------------------------------------------


@pytest.mark.parametrize(
    ("feed", "item", "severity", "rule"),
    [
        (Feed.GUARDDUTY, FINDINGS[0], Severity.CRITICAL, "R-SOURCE-HIGH"),
        (Feed.GUARDDUTY, FINDINGS[1], Severity.INFO, None),
        (Feed.GUARDDUTY, FINDINGS[2], Severity.CRITICAL, "R-SOURCE-HIGH"),
        (Feed.GUARDDUTY, FINDINGS[3], Severity.INFO, None),
        (Feed.CLOUDTRAIL, EVENTS[0], Severity.INFO, None),
        (Feed.CLOUDTRAIL, EVENTS[1], Severity.INFO, None),
        (Feed.CLOUDTRAIL, EVENTS[2], Severity.INFO, None),  # 1 échec : sous le seuil
        (Feed.CLOUDTRAIL, EVENTS[3], Severity.INFO, None),
        (Feed.CLOUDTRAIL_GLOBAL, GLOBAL[0], Severity.INFO, None),
        (Feed.CLOUDTRAIL_GLOBAL, GLOBAL[1], Severity.INFO, None),
    ],
)
def test_triage_classifies_aws_events_as_intended(
    feed: Feed, item: dict[str, Any], severity: Severity, rule: str | None
) -> None:
    classification = classify(normalize_record(raw_record(feed, item, SALT)))
    assert (classification.severity, classification.primary_rule) == (severity, rule)


# --- Contrat OCSF -------------------------------------------------------------------------------

_EVENT_TYPE = re.compile(r"^aws\.[a-z_]+\.[a-z_]+$")


@pytest.mark.parametrize(("feed", "item"), ALL_ITEMS)
def test_every_event_honours_the_ocsf_contract(feed: Feed, item: dict[str, Any]) -> None:
    record = raw_record(feed, item, SALT)
    event = normalize_record(record)
    assert isinstance(event, OcsfEvent)
    assert _EVENT_TYPE.fullmatch(record.event_type)
    assert parse_ocsf(event.to_json_dict()) == event
    assert event.metadata.service == "aws"
    assert event.metadata.original_event_id
    check_raw_payload(record.payload)
    dumped = json.dumps(event.to_json_dict(), ensure_ascii=False)
    for english in (item.get("Title"), item.get("Description")):
        if english:
            assert english not in dumped


def test_original_event_ids_are_unique() -> None:
    ids = [
        normalize_record(raw_record(f, i, SALT)).metadata.original_event_id for f, i in ALL_ITEMS
    ]
    assert len(ids) == len(set(ids))


# --- Identifiant de clé : empreinte avant masquage, jamais en clair ------------------------------


@pytest.mark.parametrize(("feed", "item"), ALL_ITEMS)
def test_the_full_access_key_id_is_never_kept(feed: Feed, item: dict[str, Any]) -> None:
    record = raw_record(feed, item, SALT)
    stored = json.dumps(record.payload, ensure_ascii=False, default=str) + json.dumps(
        normalize_record(record).to_json_dict(), ensure_ascii=False
    )
    for key in (KEY, OTHER_KEY):
        assert key not in stored
        assert key[4:-4] not in stored


def test_two_keys_with_the_same_mask_get_different_fingerprints() -> None:
    a = normalize_record(raw_record(Feed.GUARDDUTY, FINDINGS[0], SALT))
    b = normalize_record(raw_record(Feed.GUARDDUTY, FINDINGS[2], SALT))
    assert a.actor is not None
    assert b.actor is not None
    assert a.actor.credential_uid == b.actor.credential_uid == "AKIA••••MPLE"
    assert a.actor.credential_fingerprint != b.actor.credential_fingerprint


def test_guardduty_and_cloudtrail_give_the_same_fingerprint_for_the_same_key() -> None:
    a = normalize_record(raw_record(Feed.GUARDDUTY, FINDINGS[0], SALT))
    b = normalize_record(raw_record(Feed.CLOUDTRAIL, EVENTS[0], SALT))
    assert a.actor is not None
    assert b.actor is not None
    assert a.actor.credential_fingerprint == b.actor.credential_fingerprint


def test_without_the_organization_salt_the_key_is_shown_masked_and_never_correlated() -> None:
    event = normalize_record(raw_record(Feed.CLOUDTRAIL, EVENTS[0], None))
    assert event.actor is not None
    assert event.actor.credential_uid == "AKIA••••MPLE"
    assert event.actor.credential_fingerprint is None


def test_a_fingerprint_planted_in_the_response_is_never_trusted() -> None:
    item = dict(FINDINGS[0], access_key_fingerprint=credential_fingerprint(SALT, "autre"))
    record = raw_record(Feed.GUARDDUTY, item, SALT)
    assert record.payload["access_key_fingerprint"] == credential_fingerprint(SALT, KEY)


# --- Valeurs hostiles ---------------------------------------------------------------------------


def test_hostile_names_are_bounded_cleaned_and_scrubbed() -> None:
    token = "gh" + "p_" + "Leak" * 9
    item = json.loads(json.dumps(FINDINGS[0]))
    item["Resource"]["S3BucketDetails"][0]["Name"] = "a" * 5_000 + "\x1b[2J\u202e" + token
    item["Resource"]["AccessKeyDetails"]["UserName"] = "deploy\x00-bot " + token
    event = normalize_record(raw_record(Feed.GUARDDUTY, item, SALT))
    dumped = json.dumps(event.to_json_dict(), ensure_ascii=False)
    for bad in (token, "\x1b", "\x00", "\u202e"):
        assert bad not in dumped
    assert event.resource is not None
    assert event.resource.name is not None
    assert len(event.resource.name) <= 256


@pytest.mark.parametrize(
    "item",
    [
        "pas un objet",
        {},
        {
            "Id": "x" * 200,
            "Type": "Recon:EC2/PortProbeUnprotectedPort",
            "UpdatedAt": "2026-11-21T00:00:00Z",
        },
        {
            "Id": "abc",
            "Type": "Recon:EC2/Port Probe; rm -rf /",
            "UpdatedAt": "2026-11-21T00:00:00Z",
        },
        {"Id": "abc", "Type": "Recon:EC2/PortProbeUnprotectedPort", "UpdatedAt": "hier"},
        {
            "Id": "abc",
            "Type": "Recon:EC2/PortProbeUnprotectedPort",
            "UpdatedAt": "2026-11-21T00:00:00",
        },
        {"Id": "abc", "Type": "Recon:EC2/PortProbeUnprotectedPort", "UpdatedAt": 1795228800},
    ],
)
def test_malformed_findings_are_refused_by_normalize(item: object) -> None:
    with pytest.raises(ValueError, match=r".+"):
        normalize_record(raw_record(Feed.GUARDDUTY, item, SALT))


@pytest.mark.parametrize("severity", [-1, 11, "8", None, True, float("nan")])
def test_an_unusable_severity_is_unknown_not_invented(severity: object) -> None:
    item = dict(FINDINGS[1], Severity=severity)
    event = normalize_record(raw_record(Feed.GUARDDUTY, item, SALT))
    assert event.severity_id == 0


@pytest.mark.parametrize(
    "item",
    [
        "pas un objet",
        {},
        {"EventId": "e1", "EventName": "CreateUser"},  # sans date
        {"EventId": "e1", "EventName": "Create User; x", "EventTime": "2026-11-21T00:00:00Z"},
        {"EventName": "CreateUser", "EventTime": "2026-11-21T00:00:00Z"},  # sans identifiant
    ],
)
def test_malformed_cloudtrail_events_are_refused_by_normalize(item: object) -> None:
    with pytest.raises(ValueError, match=r".+"):
        normalize_record(raw_record(Feed.CLOUDTRAIL, item, SALT))


@pytest.mark.parametrize(
    "inner",
    ["pas du json", '{"a": 1, "a": 2}', "[NaN]", "[" * 100_000, json.dumps({"x": "y" * 300_000})],
)
def test_an_unreadable_cloudtrail_detail_falls_back_to_the_summary_fields(inner: str) -> None:
    item = dict(EVENTS[0], CloudTrailEvent=inner)
    record = raw_record(Feed.CLOUDTRAIL, item, SALT)
    check_raw_payload(record.payload)
    event = normalize_record(record)
    assert event.class_uid == 6003
    assert event.src_endpoint is None
    # La clé de l'en-tête de l'événement reste empreintée, jamais conservée.
    assert event.actor is not None
    assert event.actor.credential_fingerprint == credential_fingerprint(SALT, KEY)
    assert KEY not in json.dumps(record.payload, default=str)
