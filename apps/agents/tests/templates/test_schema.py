"""`IncidentText` : le schéma strict refuse tout texte cassé, quel que soit le provider."""

from typing import Any

import pytest
from pydantic import ValidationError

from clearsoc_agents.llm.base import IncidentText, text_problems

GOOD = "Une clé d'accès a été détectée en clair dans le dépôt acme-corp/api-gateway à 03:41 UTC."


def _text(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "title": "Clé d'accès exposée dans acme-corp/api-gateway",
        "summary": {
            "happened": GOOD,
            "impact": "Toute personne qui lit le dépôt peut utiliser la clé.",
            "exposed": {"heading": "Secret concerné", "lines": ["clé d'accès · AKIA••••MPLE"]},
        },
        "reasoning": [
            "Le secret est écrit en clair dans un fichier suivi par Git.",
            "Le dépôt est public : n'importe qui peut lire le commit.",
        ],
        "playbook": [
            {"id": f"step-{n}", "title": f"Étape numéro {n}", "description": GOOD}
            for n in range(1, 5)
        ],
    }
    data.update(overrides)
    return data


def test_a_good_text_is_accepted() -> None:
    text = IncidentText.model_validate(_text())
    assert text.summary_json()["exposed"] == {
        "heading": "Secret concerné",
        "lines": ["clé d'accès · AKIA••••MPLE"],
    }
    assert [s["id"] for s in text.playbook_json()] == ["step-1", "step-2", "step-3", "step-4"]


@pytest.mark.parametrize(
    "bad",
    [
        "La clé None a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé null a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé undefined a été trouvée dans le dépôt, à vérifier en priorité.",
        "La clé {key} a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé [] a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé  a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé\u00a0\u00a0a été trouvée dans le dépôt, à vérifier en priorité.",
        "La clé a été trouvée dans le dépôt. . À vérifier en priorité absolue.",
        "La clé a été trouvée dans le dépôt , à vérifier en priorité absolue.",
        "La clé <b>AKIA</b> a été trouvée dans le dépôt, à vérifier en priorité.",
        "La clé **AKIA** a été trouvée dans le dépôt, à vérifier en priorité.",
        "La clé `AKIA` a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé a été trouvée dans le dépôt,\nà vérifier en priorité absolue.",
        " La clé a été trouvée dans le dépôt, à vérifier en priorité absolue.",
        "La clé AKIAIOSFODNN7EXAMPLE a été trouvée dans le dépôt, à vérifier vite.",
        "Le jeton ghp_" + "a" * 36 + " a été trouvé dans le dépôt, à vérifier.",
        "Le mot de passe password=Sup3rS3cret! a été trouvé dans le dépôt.",
    ],
    ids=[
        "None",
        "null",
        "undefined",
        "accolades",
        "crochets",
        "double-espace",
        "double-insecable",
        "phrase-vide",
        "espace-avant-virgule",
        "html",
        "markdown-gras",
        "markdown-code",
        "retour-ligne",
        "espace-initiale",
        "cle-aws-en-clair",
        "jeton-github-en-clair",
        "mot-de-passe-en-clair",
    ],
)
def test_broken_text_is_refused(bad: str) -> None:
    assert text_problems(bad)
    data = _text()
    data["summary"]["happened"] = bad
    with pytest.raises(ValidationError):
        IncidentText.model_validate(data)


def test_a_quoted_value_may_contain_an_absent_like_word() -> None:
    """Un titre de finding « NULL Pointer Dereference » est une donnée, pas un reste de gabarit."""
    assert text_problems("La source signale « NULL Pointer Dereference in libfoo ».") == []
    assert text_problems("La source signale NULL Pointer Dereference in libfoo.")


def test_the_problems_never_quote_the_value() -> None:
    secret = "AKIAIOSFODNN7EXAMPLE"
    assert all(secret not in p for p in text_problems(f"La clé {secret} est exposée."))


@pytest.mark.parametrize("count", [1, 5])
def test_reasoning_has_two_to_four_entries(count: int) -> None:
    reasons = [
        f"Raison numéro {n}, appuyée sur un fait observé dans l'incident." for n in range(count)
    ]
    with pytest.raises(ValidationError):
        IncidentText.model_validate(_text(reasoning=reasons))


@pytest.mark.parametrize("count", [3, 6])
def test_playbook_has_four_or_five_steps(count: int) -> None:
    steps = [
        {"id": f"step-{n}", "title": "Étape", "description": GOOD} for n in range(1, count + 1)
    ]
    with pytest.raises(ValidationError):
        IncidentText.model_validate(_text(playbook=steps))


def test_steps_are_numbered_in_order() -> None:
    steps = [{"id": f"step-{n}", "title": "Étape", "description": GOOD} for n in (1, 3, 2, 4)]
    with pytest.raises(ValidationError):
        IncidentText.model_validate(_text(playbook=steps))


def test_a_repeated_reason_is_refused() -> None:
    reason = "Le secret est écrit en clair dans un fichier suivi par Git."
    with pytest.raises(ValidationError):
        IncidentText.model_validate(_text(reasoning=[reason, reason]))


def test_unknown_fields_and_severity_are_refused() -> None:
    """Un provider ne décide jamais de la sévérité : le schéma n'a aucun champ pour ça."""
    with pytest.raises(ValidationError):
        IncidentText.model_validate(_text(severity="critical"))


@pytest.mark.parametrize("title", ["x" * 81, "Trop court", "Titre avec None dedans, à corriger"])
def test_title_is_short_and_clean(title: str) -> None:
    data = _text(title=title)
    if len(title) == 10:  # 10 caractères : la borne basse est admise
        IncidentText.model_validate(data)
        return
    with pytest.raises(ValidationError):
        IncidentText.model_validate(data)
