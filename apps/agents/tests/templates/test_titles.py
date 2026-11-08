"""Titres rédigés par les templates, et cohérence des chiffres affichés.

Un titre : 80 caractères au plus, en français, avec la ressource, l'adresse ou la CVE, et
jamais le texte brut de la source (qui reste dans l'alerte et la chronologie).
"""

import re
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agents_support import T0
from clearsoc_agents.llm.base import TITLE_MAX
from clearsoc_agents.llm.templates import _fr as fr
from clearsoc_agents.llm.templates import render_text
from scripts.scenarios import all_scenarios
from scripts.scenarios.offline import OfflineIncident, replay
from templates_support import alert_of, exfiltration_event, facts_of, failure_event

NBSP = "\u00a0"
ALL = [item for scenario in all_scenarios() for item in replay(scenario)]
# Mots anglais qu'on trouve dans les titres bruts des sources, jamais dans un titre rédigé.
ENGLISH = re.compile(
    r"(?i)\b(the|of|in|from|by|with|vulnerability|bypass|authorization|unauthorized|"
    r"anomalous|failed|access key|exposed)\b"
)
# Ce que chaque titre doit dire, par template.
COHERENT = {
    "exposed_secret": re.compile(r" exposée? dans "),
    "vuln_critical": re.compile(r"^CVE-\d{4}-\d{4,7} "),
    "ssh_bruteforce": re.compile(r"[Bb]rute force depuis \S+"),
    "public_exposure": re.compile(r" exposée? publiquement"),
    "mass_download": re.compile(r"^Lecture massive "),
    "suspicious_login": re.compile(r"^(Connexion au compte|Clé du compte|Activité du compte) "),
}


def _ids(item: OfflineIncident) -> str:
    return f"{item.context.incident_id}-{item.rendered.template}"


@pytest.mark.parametrize("item", ALL, ids=_ids)
def test_titles_are_short_french_and_not_the_raw_source_title(item: OfflineIncident) -> None:
    title = item.rendered.text.title
    assert len(title) <= TITLE_MAX
    assert title != item.context.trigger.title
    assert not ENGLISH.search(title), title
    assert COHERENT[item.rendered.template].search(title), title


def test_titles_name_the_resource_the_address_or_the_cve() -> None:
    titles = {item.rendered.text.title for item in ALL}
    assert "Bucket acme-prod-exports exposé publiquement" in titles
    assert "CVE-2023-4863 : sharp vulnérable dans acme-corp/web-app" in titles
    assert "Clé d'accès AWS exposée dans acme-corp/api-gateway puis utilisée" in titles
    assert "Connexion réussie après brute force depuis 203.0.113.42 (bastion-prod-01)" in titles
    assert "Lecture massive du bucket acme-prod-uploads par deploy-bot" in titles


def test_a_long_name_keeps_the_title_within_bounds() -> None:
    long_name = "x" * 200
    facts = facts_of(alert_of(exfiltration_event(resource={"name": long_name})))
    title = render_text(facts).text.title
    assert len(title) <= TITLE_MAX
    assert title.startswith("Lecture massive du bucket xxx")


_RATE = re.compile(
    r"(\d[\d\u00a0]*)\u00a0lectures? en (.+?), soit environ (\d[\d\u00a0]*) par minute"
)


@settings(max_examples=300, deadline=None)
@given(count=st.integers(1, 5_000_000), seconds=st.integers(60, 6 * 86_400))
def test_the_rate_matches_the_displayed_duration(count: int, seconds: int) -> None:
    """« 214 lectures en 3 minutes, soit environ 71 par minute » : jamais 74 (calculé sur
    2 min 54 s) à côté d'une durée affichée de 3 minutes."""
    event = exfiltration_event(count=count, start_time=T0, end_time=T0 + timedelta(seconds=seconds))
    text = " ".join(render_text(facts_of(alert_of(event))).text.reasoning)
    minutes = fr.displayed_minutes(timedelta(seconds=seconds))
    match = _RATE.search(text)
    if round(count / minutes) < 20:  # rythme compatible avec une lecture à la main : rien dit
        assert match is None
        assert "script" not in text
        return
    assert match is not None, text
    shown_count = int(match.group(1).replace(NBSP, ""))
    shown_rate = int(match.group(3).replace(NBSP, ""))
    assert shown_count == count
    assert match.group(2) == fr.duration(timedelta(seconds=seconds))
    assert shown_rate == round(count / minutes)


def test_the_demo_rate_is_seventy_one_per_minute() -> None:
    [item] = [i for i in ALL if i.rendered.template == "mass_download"]
    assert "214 lectures en 3\u00a0minutes, soit environ 71 par minute" in " ".join(
        item.rendered.text.reasoning
    ).replace("214\u00a0lectures", "214 lectures")


def test_repeated_threshold_is_counted_in_displayed_minutes_across_midnight() -> None:
    """« franchi à N reprises en M minutes (de X à Y UTC) » : M se lit sur X et Y (minuit)."""
    early = failure_event().model_copy(
        update={"time": datetime(2026, 10, 31, 23, 49, 45, tzinfo=UTC)}
    )
    late = failure_event().model_copy(update={"time": datetime(2026, 11, 1, 0, 6, 27, tzinfo=UTC)})
    alerts = [alert_of(early, failures=40), alert_of(late, failures=120)]
    reasons = " ".join(render_text(facts_of(*alerts)).text.reasoning)
    assert "franchi à 2 reprises en 17\u00a0minutes (de 23:49 à 00:06 UTC)" in reasons
