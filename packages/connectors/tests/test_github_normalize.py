"""Connecteur GitHub : traduction en OCSF, un test par type d'événement, et contrat OCSF.

Les réponses viennent des fixtures (`fixtures/github/`), passées par `raw_record` (ce que
`fetch_page` conserve d'un élément de l'API) puis `normalize`. Les champs OCSF sont
comparés EXACTEMENT : un champ en plus ou en moins fait échouer le test.

Contrat (decisions.md, 2.8 et 3.1) :
- la CVE est fournie dans `vulnerabilities[].cve.uid` (et `finding.cve_uids`, lu par les
  templates), jamais tirée d'un titre ;
- les titres et messages sont en français, construits à partir des champs structurés :
  aucun titre anglais de GitHub (résumé d'avis GHSA, nom de type de secret) n'est repris ;
- un secret n'est jamais conservé en clair : 4 premiers et 4 derniers caractères au plus ;
- une alerte FERMÉE (corrigée, ignorée, résolue) ne déclenche aucune règle grave.
"""

import json
import re
from typing import Any

import pytest

from clearsoc_agents.rules import classify
from clearsoc_connectors.base import RawRecord
from clearsoc_connectors.github import Feed, normalize_record, raw_record
from clearsoc_shared.enums import Severity
from clearsoc_shared.fingerprint import credential_fingerprint
from clearsoc_shared.ocsf import OcsfEvent, check_raw_payload, parse_ocsf
from github_support import fixture

DEPENDABOT_OPEN = fixture("dependabot_open.json")
DEPENDABOT_CLOSED = fixture("dependabot_closed.json")
SECRETS_OPEN = fixture("secret_scanning_open.json")
SECRETS_RESOLVED = fixture("secret_scanning_resolved.json")
AUDIT_LOG = fixture("audit_log.json")

ALL_ITEMS: list[tuple[Feed, dict[str, Any]]] = [
    *((Feed.DEPENDABOT, item) for item in DEPENDABOT_OPEN + DEPENDABOT_CLOSED),
    *((Feed.SECRET_SCANNING, item) for item in SECRETS_OPEN + SECRETS_RESOLVED),
    *((Feed.AUDIT_LOG, item) for item in AUDIT_LOG),
]
PLAINTEXT_SECRETS = [item["secret"] for item in SECRETS_OPEN + SECRETS_RESOLVED]

WEB_APP = {"type": "repository", "name": "acme-corp/web-app", "uid": "1296269"}


def _normalized(feed: Feed, item: dict[str, Any]) -> tuple[RawRecord, dict[str, Any]]:
    record = raw_record(feed, item)
    return record, normalize_record(record).to_json_dict()


# --- Dependabot ---------------------------------------------------------------------------


def test_open_dependabot_alert() -> None:
    record, event = _normalized(Feed.DEPENDABOT, DEPENDABOT_OPEN[0])
    assert record.event_type == "github.dependabot_alert.open"
    assert event == {
        "class_uid": 2002,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 4,
        "time": "2026-11-20T23:12:04Z",
        "message": (
            "Dependabot signale CVE-2023-4863 dans sharp (npm), utilisé par le dépôt"
            " acme-corp/web-app."
        ),
        "metadata": {
            "service": "github",
            "product": "Dependabot",
            "original_event_id": "dependabot:1296269:42:open",
        },
        "resource": {**WEB_APP, "visibility": "public"},
        "finding": {
            "title": "Vulnérabilité CVE-2023-4863 dans sharp",
            "types": [],
            "cvss_score": 8.8,
            "cve_uids": ["CVE-2023-4863"],
            "package": {"name": "sharp", "fixed_in_version": "0.32.6"},
            "file_path": "package-lock.json",
        },
        "vulnerabilities": [{"cve": {"uid": "CVE-2023-4863"}}],
    }


def test_critical_dependabot_alert_in_a_private_repository() -> None:
    _, event = _normalized(Feed.DEPENDABOT, DEPENDABOT_OPEN[1])
    assert event["severity_id"] == 5
    assert event["resource"] == {
        "type": "repository",
        "name": "acme-corp/billing",
        "uid": "5550001",
        "visibility": "private",
    }
    assert event["finding"]["cvss_score"] == 10.0
    assert event["finding"]["package"] == {
        "name": "org.apache.logging.log4j:log4j-core",
        "fixed_in_version": "2.15.0",
    }
    assert event["finding"]["file_path"] == "billing/pom.xml"
    assert event["vulnerabilities"] == [{"cve": {"uid": "CVE-2021-44228"}}]


def test_advisory_without_cve_or_score_is_named_by_its_ghsa_and_has_no_invented_score() -> None:
    _, event = _normalized(Feed.DEPENDABOT, DEPENDABOT_OPEN[2])
    assert event["severity_id"] == 3
    assert event["finding"]["title"] == "Vulnérabilité GHSA-h75v-3vvj-5mfj dans jinja2"
    # Score 0.0 sans vecteur = pas de score chez GitHub : on n'en invente pas.
    assert "cvss_score" not in event["finding"]
    assert event["finding"]["cve_uids"] == []
    assert "vulnerabilities" not in event
    # Pas de version corrigée : pas de `fixed_in_version` (le playbook propose une mitigation).
    assert event["finding"]["package"] == {"name": "jinja2"}


def test_fixed_dependabot_alert_is_closed_and_carries_no_score() -> None:
    record, event = _normalized(Feed.DEPENDABOT, DEPENDABOT_CLOSED[0])
    assert record.event_type == "github.dependabot_alert.fixed"
    assert event == {
        "class_uid": 2002,
        "category_uid": 2,
        "activity_id": 3,
        "severity_id": 1,
        "time": "2026-11-20T18:30:00Z",
        "message": (
            "Dependabot indique que CVE-2025-29927 est corrigée dans next (npm) sur le dépôt"
            " acme-corp/web-app."
        ),
        "metadata": {
            "service": "github",
            "product": "Dependabot",
            "original_event_id": "dependabot:1296269:41:fixed",
        },
        "resource": {**WEB_APP, "visibility": "public"},
        "finding": {
            "title": "Vulnérabilité CVE-2025-29927 corrigée dans next",
            "types": [],
            "cve_uids": ["CVE-2025-29927"],
            "package": {"name": "next", "fixed_in_version": "15.2.3"},
            "file_path": "package-lock.json",
        },
        "vulnerabilities": [{"cve": {"uid": "CVE-2025-29927"}}],
    }


def test_dismissed_dependabot_alerts() -> None:
    record, event = _normalized(Feed.DEPENDABOT, DEPENDABOT_CLOSED[1])
    assert record.event_type == "github.dependabot_alert.dismissed"
    assert (event["activity_id"], event["severity_id"]) == (3, 1)
    assert event["time"] == "2026-11-20T17:00:00Z"
    assert event["finding"]["title"] == "Alerte CVE-2020-14343 ignorée pour pyyaml"
    assert event["message"] == (
        "L'alerte Dependabot CVE-2020-14343 sur pyyaml (pip) a été ignorée dans le dépôt"
        " acme-corp/api (motif : dépendance non utilisée)."
    )
    assert "cvss_score" not in event["finding"]
    # Le commentaire libre de la personne qui a ignoré l'alerte n'est pas repris.
    assert "offline" not in json.dumps(event)

    record, event = _normalized(Feed.DEPENDABOT, DEPENDABOT_CLOSED[2])
    assert record.event_type == "github.dependabot_alert.dismissed"
    assert event["time"] == "2026-11-20T16:00:05Z"
    assert event["message"] == (
        "L'alerte Dependabot GHSA-p5wg-g6qr-c7cg sur eslint (npm) a été ignorée"
        " automatiquement dans le dépôt acme-corp/web-app."
    )


# --- Secret scanning ----------------------------------------------------------------------


def test_exposed_aws_key() -> None:
    record, event = _normalized(Feed.SECRET_SCANNING, SECRETS_OPEN[0])
    assert record.event_type == "github.secret_scanning_alert.open"
    assert event == {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 5,
        "time": "2026-11-21T02:14:09Z",
        "message": (
            "Le secret scanning de GitHub a détecté une clé d'accès AWS dans le dépôt"
            " acme-corp/web-app (fichier config/.env)."
        ),
        "metadata": {
            "service": "github",
            "product": "Secret scanning",
            "original_event_id": "secret_scanning:1296269:2:open",
        },
        "resource": {**WEB_APP, "visibility": "public"},
        "finding": {
            "title": "Clé d'accès AWS exposée dans le dépôt acme-corp/web-app",
            "types": ["secret-exposed"],
            "cve_uids": [],
            "file_path": "config/.env",
            "commit_uid": "a3f9c1e7d2b84f6a9e0c5d1b3a7f2e8c4d6b9a01",
            "credential_uid": "AKIA••••MPLE",
            "validity": "active",
        },
    }


def test_generic_secret_with_unknown_validity_in_a_private_repository() -> None:
    _, event = _normalized(Feed.SECRET_SCANNING, SECRETS_OPEN[1])
    assert event["severity_id"] == 4
    assert event["finding"] == {
        "title": "Secret exposé dans le dépôt acme-corp/api",
        "types": ["secret-exposed"],
        "cve_uids": [],
        "credential_uid": "corr••••0000",
    }
    assert event["message"] == (
        "Le secret scanning de GitHub a détecté un secret dans le dépôt acme-corp/api."
    )
    assert event["resource"]["visibility"] == "private"


def test_resolved_secret_alert_is_closed_and_no_longer_an_exposure() -> None:
    record, event = _normalized(Feed.SECRET_SCANNING, SECRETS_RESOLVED[0])
    assert record.event_type == "github.secret_scanning_alert.resolved"
    assert event == {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 3,
        "severity_id": 1,
        "time": "2026-11-20T19:45:00Z",
        "message": (
            "L'alerte de secret scanning n° 1 du dépôt acme-corp/web-app a été fermée :"
            " secret révoqué."
        ),
        "metadata": {
            "service": "github",
            "product": "Secret scanning",
            "original_event_id": "secret_scanning:1296269:1:resolved",
        },
        "resource": {**WEB_APP, "visibility": "public"},
        "finding": {
            "title": "Alerte de secret fermée dans le dépôt acme-corp/web-app (secret révoqué)",
            "types": [],
            "cve_uids": [],
            "credential_uid": "AKIA••••MPLE",
            "validity": "inactive",
        },
    }


# --- Journal d'audit ----------------------------------------------------------------------


def test_repository_made_public() -> None:
    record, event = _normalized(Feed.AUDIT_LOG, AUDIT_LOG[0])
    assert record.event_type == "github.audit_log.repo_made_public"
    assert event == {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 3,
        "time": "2026-11-21T02:40:00Z",
        "message": "jdupont a rendu public le dépôt acme-corp/infra (journal d'audit GitHub).",
        "metadata": {
            "service": "github",
            "product": "Journal d'audit",
            "original_event_id": "audit_log:b9mXq3AXyLpwNYdHbL1a2A",
        },
        "actor": {"user": "jdupont", "ip": "203.0.113.42"},
        "src_endpoint": {"ip": "203.0.113.42", "geo": {"country_code": "NL"}},
        "resource": {"type": "repository", "name": "acme-corp/infra", "visibility": "public"},
        "finding": {
            "title": "Dépôt acme-corp/infra rendu public",
            "types": ["public-exposure"],
            "cve_uids": [],
        },
    }


def test_audit_log_event() -> None:
    record, event = _normalized(Feed.AUDIT_LOG, AUDIT_LOG[1])
    assert record.event_type == "github.audit_log.org"
    assert event == {
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 1,
        "severity_id": 1,
        "time": "2026-11-21T02:00:00Z",
        "message": (
            "Journal d'audit GitHub : org.add_member par maxime-acme sur acme-corp"
            " (utilisateur ext-contractor)."
        ),
        "metadata": {
            "service": "github",
            "product": "Journal d'audit",
            "original_event_id": "audit_log:Qz7c1pLm0sXwK2rT9bVy4g",
        },
        "actor": {"user": "maxime-acme"},
        "resource": {"type": "organization", "name": "acme-corp"},
    }


def test_audit_log_deletion_keeps_the_actor_address() -> None:
    record, event = _normalized(Feed.AUDIT_LOG, AUDIT_LOG[2])
    assert record.event_type == "github.audit_log.repo"
    assert event["activity_id"] == 4
    assert event["actor"] == {"user": "jdupont", "ip": "198.51.100.7"}
    assert event["src_endpoint"] == {"ip": "198.51.100.7"}
    assert event["resource"] == {"type": "repository", "name": "acme-corp/old-landing"}
    assert event["message"] == (
        "Journal d'audit GitHub : repo.destroy par jdupont sur acme-corp/old-landing."
    )


# --- Ce que les règles en font (contrat avec le Triage, sans logique propre à GitHub) ------


@pytest.mark.parametrize(
    ("feed", "item", "severity", "rule"),
    [
        (Feed.SECRET_SCANNING, SECRETS_OPEN[0], Severity.CRITICAL, "R-SECRET-EXPOSED"),
        (Feed.SECRET_SCANNING, SECRETS_OPEN[1], Severity.CRITICAL, "R-SECRET-EXPOSED"),
        (Feed.SECRET_SCANNING, SECRETS_RESOLVED[0], Severity.INFO, None),
        (Feed.DEPENDABOT, DEPENDABOT_OPEN[0], Severity.WARNING, "R-VULN-HIGH"),
        (Feed.DEPENDABOT, DEPENDABOT_OPEN[1], Severity.WARNING, "R-VULN-CRITICAL"),
        (Feed.DEPENDABOT, DEPENDABOT_OPEN[2], Severity.INFO, None),
        # Corrigée ou ignorée : même avec un CVSS de 9,8 chez GitHub, rien de grave.
        (Feed.DEPENDABOT, DEPENDABOT_CLOSED[0], Severity.INFO, None),
        (Feed.DEPENDABOT, DEPENDABOT_CLOSED[1], Severity.INFO, None),
        (Feed.DEPENDABOT, DEPENDABOT_CLOSED[2], Severity.INFO, None),
        (Feed.AUDIT_LOG, AUDIT_LOG[0], Severity.WARNING, "R-PUBLIC-EXPOSURE"),
        (Feed.AUDIT_LOG, AUDIT_LOG[1], Severity.INFO, None),
        (Feed.AUDIT_LOG, AUDIT_LOG[2], Severity.INFO, None),
    ],
)
def test_triage_classifies_github_events_as_intended(
    feed: Feed, item: dict[str, Any], severity: Severity, rule: str | None
) -> None:
    classification = classify(normalize_record(raw_record(feed, item)))
    assert (classification.severity, classification.primary_rule) == (severity, rule)


# --- Contrat OCSF : chaque événement produit ---------------------------------------------

_EVENT_TYPE = re.compile(r"^github\.[a-z_]+\.[a-z_]+$")
_ENGLISH = re.compile(
    r"(?i)\b(vulnerability|vulnerable|injection|bypass|improper|access key|password|"
    r"exceeded|detected|repository)\b"
)


@pytest.mark.parametrize(("feed", "item"), ALL_ITEMS)
def test_every_event_honours_the_ocsf_contract(feed: Feed, item: dict[str, Any]) -> None:
    record = raw_record(feed, item)
    event = normalize_record(record)
    assert isinstance(event, OcsfEvent)
    assert _EVENT_TYPE.fullmatch(record.event_type)
    # Relu par le schéma borné : ce que `ingest()` stocke est valide tel quel.
    assert parse_ocsf(event.to_json_dict()) == event
    assert event.metadata.service == "github"
    assert event.metadata.original_event_id
    assert event.time.tzinfo is not None
    # CVE : dans le champ dédié, identique à celle que lisent les templates.
    if event.finding is not None and event.finding.cve_uids:
        assert [v.cve.uid for v in event.vulnerabilities or []] == event.finding.cve_uids
    # Textes en français : aucun mot anglais des titres de GitHub.
    texts = [event.message, event.finding.title if event.finding else None]
    assert not [t for t in texts if t and _ENGLISH.search(t)]
    advisory = item.get("security_advisory") or {}
    for english in (advisory.get("summary"), advisory.get("description")):
        if english:
            assert english not in json.dumps(event.to_json_dict(), ensure_ascii=False)
    # Payload brut conservé : borné comme tout payload stocké.
    check_raw_payload(record.payload)


def test_original_event_ids_are_unique_and_distinguish_opening_from_closing() -> None:
    ids = [normalize_record(raw_record(f, i)).metadata.original_event_id for f, i in ALL_ITEMS]
    assert len(ids) == len(set(ids))


def test_cve_comes_from_the_advisory_not_from_a_title() -> None:
    item = json.loads(json.dumps(DEPENDABOT_OPEN[2]))
    item["security_advisory"]["summary"] = "Fixes CVE-2099-0001 and CVE-2099-0002"
    event = normalize_record(raw_record(Feed.DEPENDABOT, item))
    assert event.finding is not None
    assert event.finding.cve_uids == []
    assert event.vulnerabilities is None


# --- Secrets : jamais en clair -----------------------------------------------------------


@pytest.mark.parametrize(("feed", "item"), ALL_ITEMS)
def test_no_plaintext_secret_survives_in_the_record_or_the_event(
    feed: Feed, item: dict[str, Any]
) -> None:
    record = raw_record(feed, item)
    stored = json.dumps(record.payload, ensure_ascii=False) + json.dumps(
        normalize_record(record).to_json_dict(), ensure_ascii=False
    )
    for secret in PLAINTEXT_SECRETS:
        assert secret not in stored
        assert secret[4:-4] not in stored
    assert "secret" not in record.payload


def test_the_masked_secret_keeps_four_characters_at_each_end() -> None:
    record = raw_record(Feed.SECRET_SCANNING, SECRETS_OPEN[0])
    assert record.payload["secret_masked"] == "AKIA••••MPLE"


def test_a_huge_repository_object_is_trimmed_to_what_is_used() -> None:
    item = json.loads(json.dumps(DEPENDABOT_OPEN[0]))
    item["repository"].update({f"{n}_url": f"https://api.github.com/x/{n}" for n in range(100)})
    item["security_advisory"]["references"] = [{"url": "https://e.test"}] * 500
    record = raw_record(Feed.DEPENDABOT, item)
    check_raw_payload(record.payload)
    assert set(record.payload["repository"]) <= {"id", "name", "full_name", "private", "visibility"}
    assert "references" not in record.payload["security_advisory"]


# --- Valeurs hostiles --------------------------------------------------------------------


def test_hostile_names_are_bounded_cleaned_and_scrubbed() -> None:
    token = "gh" + "p_" + "Leak" * 9
    item = json.loads(json.dumps(SECRETS_OPEN[0]))
    item["repository"]["full_name"] = "acme-corp/" + "a" * 5_000 + "\x1b[31m\u202e" + token
    item["first_location_detected"]["path"] = "config/\x00.env " + token
    event = normalize_record(raw_record(Feed.SECRET_SCANNING, item))
    dumped = json.dumps(event.to_json_dict(), ensure_ascii=False)
    assert token not in dumped
    assert "\x1b" not in dumped
    assert "\x00" not in dumped
    assert "\u202e" not in dumped
    assert event.resource is not None
    assert event.resource.name is not None
    assert len(event.resource.name) <= 256


@pytest.mark.parametrize(
    "item",
    [
        "pas un objet",
        [1, 2],
        {},
        {"state": "open"},
        {"state": "open", "repository": "acme"},
        {"state": "open", "repository": {"id": 1}, "created_at": "hier"},
        {"state": "open", "repository": {"id": 1, "full_name": "a/b"}, "created_at": 1700000000},
        {
            "state": "open",
            "repository": {"id": 1, "full_name": "a/b"},
            "created_at": "2026-11-20T23:12:04",  # sans fuseau
        },
        {"state": "reopened", "repository": {"id": 1, "full_name": "a/b"}},
    ],
)
@pytest.mark.parametrize("feed", [Feed.DEPENDABOT, Feed.SECRET_SCANNING])
def test_malformed_alerts_are_refused_by_normalize(feed: Feed, item: object) -> None:
    with pytest.raises(ValueError, match=r".+"):
        normalize_record(raw_record(feed, item))


@pytest.mark.parametrize(
    "item",
    [
        {},
        {"action": "repo.destroy", "_document_id": "x1"},
        {"action": "repo.destroy", "_document_id": "x1", "@timestamp": "2026-11-21"},
        {"action": "repo.destroy", "_document_id": "x1", "@timestamp": True},
        {"action": "repo.destroy", "_document_id": "x1", "@timestamp": 10**20},
        {"action": "REPO DESTROY; rm -rf /", "_document_id": "x1", "@timestamp": 1795222800000},
        {"action": "repo.destroy", "@timestamp": 1795222800000},
    ],
)
def test_malformed_audit_entries_are_refused_by_normalize(item: object) -> None:
    with pytest.raises(ValueError, match=r".+"):
        normalize_record(raw_record(Feed.AUDIT_LOG, item))


def test_an_invalid_actor_address_is_dropped_not_trusted() -> None:
    item = dict(AUDIT_LOG[2], actor_ip="203.0.113.999")
    event = normalize_record(raw_record(Feed.AUDIT_LOG, item))
    assert event.actor is not None
    assert event.actor.ip is None
    assert event.src_endpoint is None


# --- Corrélation : empreinte salée de la valeur complète, calculée avant le masquage --------

SALT = "0123456789abcdef" * 4


def test_the_fingerprint_is_computed_on_the_full_value_before_masking() -> None:
    record = raw_record(Feed.SECRET_SCANNING, SECRETS_OPEN[0], salt=SALT)
    expected = credential_fingerprint(SALT, "AKIAIOSFODNN7EXAMPLE")
    assert record.payload["secret_fingerprint"] == expected
    assert record.payload["secret_masked"] == "AKIA••••MPLE"
    event = normalize_record(record)
    assert event.finding is not None
    assert event.finding.credential_fingerprint == expected
    assert event.finding.credential_uid == "AKIA••••MPLE"
    stored = json.dumps(record.payload) + json.dumps(event.to_json_dict())
    assert "AKIAIOSFODNN7EXAMPLE" not in stored
    assert "IOSFODNN7EXA" not in stored


def test_two_different_keys_with_the_same_mask_do_not_share_a_fingerprint() -> None:
    other = json.loads(json.dumps(SECRETS_OPEN[0]))
    other["secret"] = "AKIAZZZZZZZZZZZZMPLE"
    a = normalize_record(raw_record(Feed.SECRET_SCANNING, SECRETS_OPEN[0], salt=SALT))
    b = normalize_record(raw_record(Feed.SECRET_SCANNING, other, salt=SALT))
    assert a.finding is not None
    assert b.finding is not None
    assert a.finding.credential_uid == b.finding.credential_uid
    assert a.finding.credential_fingerprint != b.finding.credential_fingerprint


@pytest.mark.parametrize("secret", ["AKIA••••MPLE", "AKIA************MPLE", "", None, 42])
def test_without_the_full_value_the_secret_is_shown_masked_and_never_correlated(
    secret: object,
) -> None:
    item = json.loads(json.dumps(SECRETS_OPEN[0]))
    item["secret"] = secret
    record = raw_record(Feed.SECRET_SCANNING, item, salt=SALT)
    assert "secret_fingerprint" not in record.payload
    event = normalize_record(record)
    assert event.finding is not None
    assert event.finding.credential_fingerprint is None


def test_without_the_organization_salt_nothing_is_correlated() -> None:
    record = raw_record(Feed.SECRET_SCANNING, SECRETS_OPEN[0])
    assert "secret_fingerprint" not in record.payload


def test_a_fingerprint_planted_in_the_response_is_never_trusted() -> None:
    item = dict(SECRETS_OPEN[0], secret_fingerprint=credential_fingerprint(SALT, "autre"))
    record = raw_record(Feed.SECRET_SCANNING, item, salt=SALT)
    assert record.payload["secret_fingerprint"] == credential_fingerprint(
        SALT, "AKIAIOSFODNN7EXAMPLE"
    )
    del item["secret"]
    assert "secret_fingerprint" not in raw_record(Feed.SECRET_SCANNING, item, salt=SALT).payload
