"""Propriétés des textes, sur des incidents générés (Hypothesis), valeurs hostiles comprises.

Pour tout incident, quel que soit le contenu des logs :
- le rendu ne lève jamais, et le template retenu est celui que `choose` désigne (aucun repli
  caché sur `generic` à cause d'un texte refusé) ;
- aucun `None`, `null`, `undefined`, accolade, crochet, balisage, double espace (insécables
  comprises), phrase vide ni retour à la ligne : le schéma strict le garantit, on le revérifie ;
- aucun secret en clair, même quand un secret est glissé dans un nom de ressource ou un titre ;
- pas de « 1 échecs » ni de « 0 lectures » ;
- chaque raison est fondée : une règle réellement déclenchée, ou un fait vrai de `FACTS`, et
  la règle principale a toujours sa raison ;
- même incident → même texte.
"""

import re
from datetime import timedelta
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agents_support import T0
from clearsoc_agents.llm.base import text_problems
from clearsoc_agents.llm.context import AlertFacts
from clearsoc_agents.llm.templates import GENERIC, choose, render_text
from clearsoc_agents.llm.templates._facts import FACTS, Facts
from clearsoc_shared.ocsf import OcsfValidationError, parse_ocsf
from clearsoc_shared.redact import find_secrets
from templates_support import alert_of, context_of

SECRETS = [
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_" + "A1b2C3d4E5" * 4,
    "npm_" + "x9Y8z7W6v5U4" * 3,
    "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "password=Sup3rS3cret!",
]
HOSTILE = [
    "None",
    "null",
    "undefined",
    "{0.__class__}",
    "${jndi:ldap://x}",
    "{{7*7}}",
    "<script>alert(1)</script>",
    "**gras**",
    "`code`",
    "[lien](http://x)",
    "a\u00a0\u00a0b",
    "  ",
    ". .",
    "…",
    "é" * 300,
]
_PLURAL_ERROR = re.compile(
    "(?<![\\d\u00a0])[01]\u00a0(échecs|lectures|alertes|périodes|minutes|secondes|jours)\\b"
)

# Un nom par ligne : « api-gateway » suivi d'une autre valeur ressemble à une clé pour gitleaks.
SAMPLE_NAMES = [
    "x",
    "bastion-prod-01",
    "acme-prod-exports",
    "acme-corp/api-gateway",
]
# Texte libre de log : lettres, chiffres, ponctuation, Unicode, et motifs hostiles.
_chars = st.characters(blacklist_categories=("Cc", "Cs"), blacklist_characters="\u2028\u2029")
free_text = st.one_of(
    st.text(_chars, min_size=1, max_size=80),
    st.sampled_from(HOSTILE),
    st.sampled_from(SECRETS),
    st.builds(
        lambda a, s: f"{a} {s}", st.text(_chars, min_size=1, max_size=20), st.sampled_from(SECRETS)
    ),
)
name = st.one_of(
    st.sampled_from(SAMPLE_NAMES),
    st.text(_chars, min_size=1, max_size=256),
    free_text,
)
ip = st.sampled_from(["203.0.113.42", "198.51.100.23", "192.0.2.1", "2001:db8::7"])
resource_type = st.sampled_from(
    ["repository", "s3-bucket", "ec2-instance", "cloud-account", "firewall", "unknown", "user"]
)
credential = st.one_of(st.none(), st.sampled_from(SECRETS[:4]), st.just("AKIA••••MPLE"))


def _maybe(strategy: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    return st.one_of(st.none(), strategy)


@st.composite
def resource(draw: st.DrawFn) -> dict[str, Any] | None:
    if draw(st.booleans()) and draw(st.booleans()):
        return None
    return {
        "type": draw(_maybe(resource_type)),
        "name": draw(name),
        "visibility": draw(_maybe(st.sampled_from(["public", "private", "internal"]))),
    }


def _event(draw: st.DrawFn, base: dict[str, Any]) -> Any:
    data = {
        "activity_id": 1,
        "time": (T0 + timedelta(seconds=draw(st.integers(0, 3600)))).isoformat(),
        "message": draw(free_text),
        "metadata": {"service": "aws", "original_event_id": draw(st.uuids()).hex},
        **base,
    }
    data = {k: v for k, v in data.items() if v is not None}
    try:
        return parse_ocsf(data)
    except OcsfValidationError:
        return None


@st.composite
def secret_alert(draw: st.DrawFn) -> AlertFacts | None:
    ev = _event(
        draw,
        {
            "class_uid": 2004,
            "category_uid": 2,
            "severity_id": draw(st.integers(0, 6)),
            "resource": draw(resource()),
            "finding": {
                "title": draw(free_text),
                "types": ["secret-exposed"],
                "file_path": draw(_maybe(name)),
                "commit_uid": draw(_maybe(st.sampled_from(["a3f9c1e7d2b8", "zz", "a" * 40]))),
                "credential_uid": draw(credential),
                "validity": draw(_maybe(st.sampled_from(["active", "inactive"]))),
            },
        },
    )
    return alert_of(ev) if ev else None


@st.composite
def vuln_alert(draw: st.DrawFn) -> AlertFacts | None:
    package = draw(
        _maybe(
            st.fixed_dictionaries(
                {"name": name, "version": _maybe(name), "fixed_in_version": _maybe(name)}
            )
        )
    )
    ev = _event(
        draw,
        {
            "class_uid": 2002,
            "category_uid": 2,
            "severity_id": draw(st.integers(0, 6)),
            "resource": draw(resource()),
            "finding": {
                "title": draw(free_text),
                "cvss_score": draw(st.floats(7, 10)),
                "cve_uids": draw(
                    st.lists(st.sampled_from(["CVE-2023-4863", "CVE-2099-12345"]), max_size=2)
                ),
                "package": package,
                "file_path": draw(_maybe(name)),
            },
        },
    )
    return alert_of(ev) if ev else None


@st.composite
def identity_alert(draw: st.DrawFn) -> AlertFacts | None:
    """Lecture massive, usage d'identité ou connexion jugés graves par la source."""
    kind = draw(st.sampled_from(["exfiltration", "usage", "login"]))
    start = T0 + timedelta(seconds=draw(st.integers(0, 600)))
    base: dict[str, Any] = {
        "class_uid": 3002 if kind == "login" else 2004,
        "category_uid": 3 if kind == "login" else 2,
        "status_id": 1 if kind == "login" else None,
        "severity_id": draw(st.integers(4, 6)),
        "actor": draw(_maybe(st.fixed_dictionaries({"user": name, "credential_uid": credential}))),
        "src_endpoint": draw(
            _maybe(
                st.fixed_dictionaries(
                    {"ip": ip, "geo": st.fixed_dictionaries({"country_name": name})}
                )
            )
        ),
        "resource": draw(resource()),
        "finding": None
        if kind == "login"
        else {
            "title": draw(free_text),
            "types": ["exfiltration"] if kind == "exfiltration" else [],
        },
    }
    if kind == "exfiltration" and draw(st.booleans()):
        base["count"] = draw(st.integers(1, 2_000_000))
        base["start_time"] = start.isoformat()
        base["end_time"] = (start + timedelta(seconds=draw(st.integers(0, 90_000)))).isoformat()
    ev = _event(draw, base)
    return alert_of(ev) if ev else None


@st.composite
def exposure_alert(draw: st.DrawFn) -> AlertFacts | None:
    ev = _event(
        draw,
        {
            "class_uid": 2003,
            "category_uid": 2,
            "severity_id": draw(st.integers(0, 3)),
            "actor": draw(_maybe(st.fixed_dictionaries({"user": name}))),
            "resource": draw(resource()),
            "finding": {"title": draw(free_text), "types": ["public-exposure"]},
        },
    )
    return alert_of(ev) if ev else None


@st.composite
def bruteforce_alert(draw: st.DrawFn, address: str) -> AlertFacts | None:
    ev = _event(
        draw,
        {
            "class_uid": 3002,
            "category_uid": 3,
            "status_id": 2,
            "severity_id": 2,
            "actor": draw(_maybe(st.fixed_dictionaries({"user": name}))),
            "src_endpoint": {"ip": address},
            "resource": draw(resource()),
        },
    )
    if ev is None:
        return None
    return alert_of(
        ev,
        failures=draw(st.integers(11, 1_000_000)),
        last_after=timedelta(seconds=draw(st.integers(0, 299))),
    )


@st.composite
def success_alert(draw: st.DrawFn, address: str) -> AlertFacts | None:
    ev = _event(
        draw,
        {
            "class_uid": 3002,
            "category_uid": 3,
            "status_id": 1,
            "severity_id": 1,
            "actor": draw(_maybe(st.fixed_dictionaries({"user": name}))),
            "src_endpoint": {"ip": address},
        },
    )
    # 0 échec : connexion ordinaire (info) ; 11 et plus : R-BRUTEFORCE-SUCCESS (critique).
    return alert_of(ev, failures=draw(st.sampled_from([0, 10, 11, 400]))) if ev else None


@st.composite
def incident(draw: st.DrawFn) -> Facts | None:
    address = draw(ip)
    first = draw(
        st.one_of(
            secret_alert(),
            vuln_alert(),
            identity_alert(),
            exposure_alert(),
            bruteforce_alert(address),
        )
    )
    if first is None or not first.rule_ids:
        return None
    others = draw(
        st.lists(
            st.one_of(bruteforce_alert(address), success_alert(address), exposure_alert()),
            max_size=4,
        )
    )
    alerts = [first, *(a for a in others if a is not None)]
    incident_id = f"inc-{draw(st.integers(1000, 99_999))}"
    return Facts(context_of(*alerts, incident_id=incident_id))


SETTINGS = settings(
    max_examples=400,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)


@SETTINGS
@given(incident())
def test_rendering_never_breaks_and_never_hides_a_fallback(facts: Facts | None) -> None:
    if facts is None:
        return
    rendered = render_text(facts)
    assert rendered.template == choose(facts).name
    for value in rendered.text.strings():
        assert text_problems(value) == []
        assert not _PLURAL_ERROR.search(value)


@SETTINGS
@given(incident())
def test_no_secret_is_ever_written_in_clear(facts: Facts | None) -> None:
    if facts is None:
        return
    joined = "\n".join(render_text(facts).text.strings())
    assert find_secrets(joined) == []
    for secret in SECRETS:
        assert secret not in joined
        assert secret.split("=")[-1] not in joined


@SETTINGS
@given(incident())
def test_every_reason_is_backed_by_a_rule_or_a_true_fact(facts: Facts | None) -> None:
    if facts is None:
        return
    rendered = render_text(facts)
    assert len(rendered.reason_basis) == len(rendered.text.reasoning)
    for basis in rendered.reason_basis:
        if basis.startswith("R-"):
            assert basis in facts.rule_ids
        else:
            assert FACTS[basis](facts), basis
    if choose(facts) is not GENERIC:
        assert facts.primary_rule in rendered.reason_basis


@SETTINGS
@given(incident())
def test_same_incident_same_text(facts: Facts | None) -> None:
    if facts is None:
        return
    again = Facts(facts.context)
    assert render_text(facts).text == render_text(again).text
