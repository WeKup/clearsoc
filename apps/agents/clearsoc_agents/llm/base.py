"""Contrat de la génération de texte : `IncidentText` (sortie) et `LLMProvider` (interface).

Le texte d'un incident (résumé, raisons, playbook) est **rédigé** par un provider à partir de
données déjà structurées (`IncidentContext`). Un provider ne décide jamais de la sévérité, du
statut ni d'une action : `IncidentText` n'a aucun champ pour ça.

`IncidentText` est strict, et le même contrôle s'applique à tous les providers : un template
qui produirait un texte cassé est rejeté comme le serait une réponse de LLM invalide.

- longueurs bornées, nombre de raisons (2 à 4, D-25) et d'étapes (4 ou 5) ;
- texte brut uniquement : ni HTML, ni Markdown, ni retour à la ligne ;
- aucun reste de gabarit ou de valeur absente : `None`, `null`, `undefined` (hors d'une valeur
  citée entre guillemets), accolades, crochets ;
- aucune double espace (insécables comprises), aucune phrase vide, aucune espace avant une
  virgule ou un point ;
- aucun secret en clair (formats de `clearsoc_shared.redact`).
"""

import re
from abc import ABC, abstractmethod
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from clearsoc_agents.llm.context import IncidentContext
from clearsoc_shared.redact import find_secrets

MIN_REASONS, MAX_REASONS = 2, 4
MIN_STEPS, MAX_STEPS = 4, 5
TITLE_MAX = 80
HAPPENED_MAX = 600
IMPACT_MAX = 300
LINE_MAX = 100
REASON_MAX = 380
STEP_TITLE_MAX = 60
STEP_DESCRIPTION_MAX = 380

_FORBIDDEN_WORDS = re.compile(r"(?i)\b(none|null|undefined|nan)\b")
# Une valeur citée (« null-checker », titre d'un finding) peut contenir un de ces mots.
_QUOTED = re.compile(r"«[^«»]*»")
_FORBIDDEN_CHARS = re.compile(r"[{}\[\]<>`*\\\n\r\t]")
_DOUBLE_SPACE = re.compile("[ \u00a0\u202f]{2,}")
_SPACE_BEFORE = re.compile("[ \u00a0\u202f][,.]")
# Phrase vide : ponctuation isolée (« . . », « : . »), point ou virgule seul entre deux espaces,
# « .. » en fin de mot, texte sans lettre ni chiffre. Pas « :: » (IPv6), « ../ » (chemin) ni « : »
# précédé d'une espace (typographie française).
_EMPTY_SENTENCE = re.compile(r"[.!?;,:]\s+[.,]|(?:^|\s)[.,](?=\s|$)|(?<!\.)\.\.(?=\s|$)|^\W*$")
_STEP_ID = re.compile(r"^step-[1-5]$")


def text_problems(value: str) -> list[str]:
    """Ce qui rend `value` impropre à l'affichage. Vide = conforme. Ne recopie jamais `value`."""
    problems = []
    if value != value.strip():
        problems.append("espace en début ou en fin")
    if _FORBIDDEN_WORDS.search(_QUOTED.sub("", value)):
        problems.append("valeur absente écrite en toutes lettres")
    if _FORBIDDEN_CHARS.search(value):
        problems.append("caractère de balisage ou de gabarit")
    if _DOUBLE_SPACE.search(value):
        problems.append("double espace")
    if _SPACE_BEFORE.search(value):
        problems.append("espace avant une ponctuation")
    if _EMPTY_SENTENCE.search(value.replace("…", "")):
        problems.append("phrase vide")
    if find_secrets(value):
        problems.append("secret en clair")
    return problems


def _plain(value: str) -> str:
    problems = text_problems(value)
    if problems:
        raise ValueError("texte refusé : " + ", ".join(problems))
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


Title = Annotated[str, StringConstraints(min_length=10, max_length=TITLE_MAX)]
Happened = Annotated[str, StringConstraints(min_length=40, max_length=HAPPENED_MAX)]
Impact = Annotated[str, StringConstraints(min_length=20, max_length=IMPACT_MAX)]
Heading = Annotated[str, StringConstraints(min_length=3, max_length=40)]
ExposedLine = Annotated[str, StringConstraints(min_length=1, max_length=LINE_MAX)]
Reason = Annotated[str, StringConstraints(min_length=30, max_length=REASON_MAX)]
StepTitle = Annotated[str, StringConstraints(min_length=5, max_length=STEP_TITLE_MAX)]
StepDescription = Annotated[str, StringConstraints(min_length=30, max_length=STEP_DESCRIPTION_MAX)]


class Exposed(_Strict):
    heading: Heading
    lines: Annotated[list[ExposedLine], Field(min_length=1, max_length=4)]


class Summary(_Strict):
    happened: Happened
    impact: Impact
    exposed: Exposed


class PlaybookStep(_Strict):
    id: str
    title: StepTitle
    description: StepDescription


class IncidentText(_Strict):
    """Le texte d'un incident, tel que l'API le sert (`title`, `summary`, `reasoning`,
    `playbook`). Le titre est rédigé, court et en français ; le titre brut de la source reste
    dans l'alerte et dans la chronologie."""

    title: Title
    summary: Summary
    reasoning: Annotated[list[Reason], Field(min_length=MIN_REASONS, max_length=MAX_REASONS)]
    playbook: Annotated[list[PlaybookStep], Field(min_length=MIN_STEPS, max_length=MAX_STEPS)]

    @model_validator(mode="after")
    def _check(self) -> Self:
        for value in self.strings():
            _plain(value)
        ids = [step.id for step in self.playbook]
        if ids != [f"step-{n}" for n in range(1, len(ids) + 1)] or not all(
            _STEP_ID.match(i) for i in ids
        ):
            raise ValueError("étapes numérotées step-1, step-2… dans l'ordre")
        if len(set(self.reasoning)) != len(self.reasoning):
            raise ValueError("raison répétée")
        return self

    def strings(self) -> list[str]:
        """Toutes les chaînes affichées, dans l'ordre de lecture."""
        summary = self.summary
        return [
            self.title,
            summary.happened,
            summary.impact,
            summary.exposed.heading,
            *summary.exposed.lines,
            *self.reasoning,
            *(part for step in self.playbook for part in (step.title, step.description)),
        ]

    def summary_json(self) -> dict[str, object]:
        """Forme stockée dans `incidents.summary_json`."""
        return self.summary.model_dump()

    def playbook_json(self) -> list[dict[str, object]]:
        """Forme stockée dans `incidents.playbook_json`."""
        return [step.model_dump() for step in self.playbook]


# --- Providers ----------------------------------------------------------------------


class ProviderError(Exception):
    """Échec d'un provider (réseau, réponse invalide…). Le texte `template` prend le relais."""


class QuotaExceededError(ProviderError):
    """Quota atteint (HTTP 429 « quota »). Jamais réessayé en boucle : le disjoncteur s'ouvre."""

    def __init__(self, retry_after_seconds: float | None = None) -> None:
        super().__init__("quota atteint")
        self.retry_after_seconds = retry_after_seconds


class LLMProvider(ABC):
    """Rédige le texte d'un incident. Ne lève que `ProviderError` en cas d'échec attendu."""

    name: str
    # Un provider indisponible (stub) est refusé dès la configuration (`select.py`).
    available: bool = True

    @abstractmethod
    async def generate_incident_text(self, context: IncidentContext) -> IncidentText: ...
