"""Ce qu'un provider sait d'un incident : `IncidentContext`.

Le contexte est construit de la même façon par l'Analyst (depuis la base) et par
`scripts.preview_texts` (depuis les scénarios, sans base) : une alerte = un `AlertFacts`. Les
valeurs viennent de l'OCSF (déjà borné à l'entrée) et des alertes ; elles restent des données
hostiles, que les templates nettoient encore avant de les écrire.

Aucune donnée de source n'y figure, hormis le **nom affichable** de la source (choisi par le
client) : ni service, ni produit. Un template ne peut donc pas brancher sur le fournisseur.
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from clearsoc_agents.rules import RULES
from clearsoc_shared.enums import IncidentOrigin, Severity
from clearsoc_shared.ocsf import OcsfEvent

MAX_CONTEXT_ALERTS = 100

_PRIORITY = {rule.id: index for index, rule in enumerate(RULES)}
_RANK = {Severity.INFO: 0, Severity.SAFE: 1, Severity.WARNING: 2, Severity.CRITICAL: 3}


def ordered_rules(rule_ids: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Règles distinctes, dans l'ordre de priorité de `RULES`. Un identifiant inconnu est ignoré."""
    return tuple(sorted({r for r in rule_ids if r in _PRIORITY}, key=_PRIORITY.__getitem__))


class AlertFacts(BaseModel):
    """Une alerte de l'incident, et l'événement OCSF qui l'a créée (None s'il a été purgé)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str
    severity: Severity
    rule_ids: tuple[str, ...]
    occurred_at: datetime
    last_occurred_at: datetime
    event_count: int = Field(ge=1)
    source_ip: str | None
    source_name: str
    event: OcsfEvent | None


class IncidentContext(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    # Identifiant public (`inc-1042`) : il fixe le choix des formulations (même id, même texte).
    incident_id: str
    origin: IncidentOrigin
    is_demo: bool
    # L'alerte qui a ouvert l'incident, puis les autres par ordre chronologique.
    trigger: AlertFacts
    others: tuple[AlertFacts, ...] = ()
    # Nombre total d'alertes reliées, même au-delà de celles transmises ici.
    alert_count: int = Field(ge=1)

    @model_validator(mode="after")
    def _bounded(self) -> "IncidentContext":
        if len(self.others) >= MAX_CONTEXT_ALERTS:
            raise ValueError("trop d'alertes dans le contexte")
        return self

    @property
    def alerts(self) -> tuple[AlertFacts, ...]:
        return (self.trigger, *self.others)

    @property
    def severity(self) -> Severity:
        return max((a.severity for a in self.alerts), key=_RANK.__getitem__)

    @property
    def rule_ids(self) -> tuple[str, ...]:
        """Toutes les règles déclenchées par les alertes de l'incident, par priorité."""
        return ordered_rules([r for a in self.alerts for r in a.rule_ids])

    @property
    def first_seen(self) -> datetime:
        return min(a.occurred_at for a in self.alerts)

    @property
    def last_seen(self) -> datetime:
        return max(a.last_occurred_at for a in self.alerts)


def build_context(
    incident_id: str,
    alerts: list[AlertFacts],
    *,
    trigger_index: int = 0,
    origin: IncidentOrigin = IncidentOrigin.LIVE,
    is_demo: bool = False,
    alert_count: int | None = None,
) -> IncidentContext:
    """Le contexte d'un incident : le déclencheur, puis les plus récentes des autres alertes."""
    trigger = alerts[trigger_index]
    others = sorted(
        (a for i, a in enumerate(alerts) if i != trigger_index), key=lambda a: a.occurred_at
    )[-(MAX_CONTEXT_ALERTS - 1) :]
    return IncidentContext(
        incident_id=incident_id,
        origin=origin,
        is_demo=is_demo,
        trigger=trigger,
        others=tuple(others),
        alert_count=alert_count or len(alerts),
    )
