"""Ce que les templates savent d'un incident, nettoyé une fois pour toutes : `Facts`.

Les templates ne lisent jamais l'OCSF directement. Ils lisent cette vue, dont chaque valeur
venue d'un log est :
- débarrassée de ses secrets (`scrub_secrets`, 4 + 4 caractères au plus) ;
- débarrassée des caractères de balisage et de gabarit (`{}[]<>`, accent grave, astérisque,
  barre oblique inverse), des caractères de contrôle et invisibles ;
- ramenée à des espaces simples et tronquée avec « … ».

Une valeur vide après nettoyage est absente : un template ne l'écrit jamais.

Les **faits observés** (`FACTS`) sont les seules raisons admises en dehors des règles. Chacun est
un prédicat sur `Facts` : un test vérifie que toute raison fondée sur un fait le voit vrai.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cached_property

from clearsoc_agents.llm.context import AlertFacts, IncidentContext
from clearsoc_agents.llm.kev import KevCatalog, KevEntry, load_kev
from clearsoc_agents.rules import R_BRUTEFORCE, R_BRUTEFORCE_SUCCESS, is_auth_failure
from clearsoc_agents.text import bounded
from clearsoc_shared.credentials import CredentialKind, credential_kind
from clearsoc_shared.enums import IncidentOrigin, Severity
from clearsoc_shared.ocsf import FindingType, OcsfClass, OcsfEvent, OcsfStatus
from clearsoc_shared.redact import is_masked, mask_secret, scrub_secrets

NAME_MAX = 64
TITLE_MAX = 140
PATH_MAX = 72
# Avant troncature : borne le travail sur une valeur énorme (l'OCSF limite déjà à 2 048).
MAX_CLEAN_INPUT = 2_048

_ABSENT_WORD = re.compile(r"(?i)\b(none|null|undefined|nan)\b")

SEVERITY_LABELS = {
    Severity.CRITICAL: "Critique",
    Severity.WARNING: "Attention",
    Severity.INFO: "Info",
    Severity.SAFE: "Sain",
}
# `severity_id` OCSF tel que la source l'a donné.
SOURCE_SEVERITY_LABELS = {4: "élevé", 5: "critique", 6: "maximal"}


# Balisage et gabarit → un équivalent typographique sans effet : « Principal * » reste lisible
# (« Principal ✱ »), « [Alerting] » devient « (Alerting) », et rien ne peut former du Markdown,
# du HTML ni un reste de gabarit.
_MARKUP_SAFE = str.maketrans(
    {
        "{": "(",
        "}": ")",
        "[": "(",
        "]": ")",
        "<": "\u2039",
        ">": "\u203a",
        "`": "'",
        "*": "✱",
        "\\": "/",
    }
)
_SPACED = re.compile(r"\s+")


def fit(text: str, limit: int) -> str:
    """`text` ramené à `limit` caractères, coupé entre deux mots, guillemets refermés.

    Dernier garde-fou des templates : une phrase qui porte plusieurs valeurs longues (noms de
    64 caractères, chemins de 72) reste dans les bornes de `IncidentText` au lieu d'être rejetée.
    """
    if len(text) <= limit:
        return text
    cut = _truncate(text, limit)
    if cut.count("«") > cut.count("»"):
        cut = _truncate(text, limit - 2) + " »"
    return cut


def _truncate(text: str, limit: int) -> str:
    """Tronque à `limit` caractères (« … » compris), entre deux mots si possible."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    space = cut.rfind(" ")
    if space >= limit // 2:
        cut = cut[:space]
    return cut.rstrip(" .,;:-(«") + "…"


def clean(value: str | None, limit: int = NAME_MAX) -> str | None:
    """Une valeur de log prête à être écrite comme texte, ou None si elle est vide."""
    if value is None:
        return None
    text = bounded(scrub_secrets(value).translate(_MARKUP_SAFE), MAX_CLEAN_INPUT)
    text = _truncate(_SPACED.sub(" ", text).strip(" .,;:-"), limit)
    # Sans lettre ni chiffre (« . », « — »), une valeur ne désigne rien : elle est absente.
    if not any(c.isalnum() for c in text):
        return None
    # Un mot qui ressemble à une valeur absente (« null-checker ») est cité : le contrôle de
    # `IncidentText` ignore ce qui est entre guillemets, jamais le reste du texte.
    return f"« {text} »" if _ABSENT_WORD.search(text) else text


def quoted(value: str | None, limit: int = TITLE_MAX) -> str | None:
    """Un texte libre de la source (titre, message), cité entre guillemets français. Les
    guillemets qu'il contient deviennent des guillemets anglais : jamais « « » » imbriqués."""
    if value is None:
        return None
    text = clean(value.replace("«", "“").replace("»", "”"), limit)
    if text is None:
        return None
    return text if text.startswith("« ") else f"« {text} »"


def credential_display(value: str | None) -> str | None:
    """L'identifiant d'un secret, toujours masqué : jamais plus de 4 + 4 caractères."""
    text = clean(value, NAME_MAX)
    if text is None:
        return None
    if is_masked(text):
        return text
    return mask_secret(text.strip("« »"))


@dataclass(frozen=True)
class ResourceView:
    name: str
    # Groupe nominal avec article (« le bucket ») et genre, pour les accords.
    noun: str
    feminine: bool
    visibility: str | None

    @property
    def phrase(self) -> str:
        """« le bucket acme-prod-exports »."""
        return f"{self.noun} {self.name}"


# Types de ressource → (groupe nominal, féminin). Des mots génériques, aucun fournisseur.
_RESOURCE_NOUNS: tuple[tuple[re.Pattern[str], str, bool], ...] = (
    (re.compile(r"(?i)service.?account"), "le compte de service", False),
    (re.compile(r"(?i)cloud.?account"), "le compte cloud", False),
    (re.compile(r"(?i)bucket"), "le bucket", False),
    (re.compile(r"(?i)repo"), "le dépôt", False),
    (re.compile(r"(?i)firewall"), "la règle de pare-feu", True),
    (re.compile(r"(?i)security.?group"), "le groupe de sécurité", False),
    (re.compile(r"(?i)database|\bdb\b"), "la base de données", True),
    (re.compile(r"(?i)instance"), "l'instance", True),
    (re.compile(r"(?i)host|\bvm\b|server|machine"), "la machine", True),
    (re.compile(r"(?i)access.?key|\bkey\b"), "la clé", True),
    (re.compile(r"(?i)account"), "le compte", False),
    (re.compile(r"(?i)package"), "le paquet", False),
    (re.compile(r"(?i)project"), "le projet", False),
    (re.compile(r"(?i)cluster"), "le cluster", False),
    (re.compile(r"(?i)function"), "la fonction", True),
    (re.compile(r"(?i)role"), "le rôle", False),
    (re.compile(r"(?i)user"), "l'utilisateur", False),
)


def resource_noun(resource_type: str | None) -> tuple[str, bool]:
    for pattern, noun, feminine in _RESOURCE_NOUNS:
        if resource_type and pattern.search(resource_type):
            return noun, feminine
    return "la ressource", True


def _is_auth_success(event: OcsfEvent | None) -> bool:
    return (
        event is not None
        and event.class_uid == OcsfClass.AUTHENTICATION
        and event.status_id == OcsfStatus.SUCCESS
    )


def _has_type(event: OcsfEvent | None, finding_type: FindingType) -> bool:
    return event is not None and event.finding is not None and finding_type in event.finding.types


class Facts:
    """Vue nettoyée d'un `IncidentContext`. Chaque propriété vaut None si l'information manque."""

    def __init__(self, context: IncidentContext, kev: KevCatalog | None = None) -> None:
        self.context = context
        self.kev = kev or load_kev()

    # --- Incident ------------------------------------------------------------------

    @property
    def incident_id(self) -> str:
        return self.context.incident_id

    @property
    def severity(self) -> Severity:
        return self.context.severity

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABELS[self.severity]

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return self.context.rule_ids

    @property
    def primary_rule(self) -> str | None:
        return self.rule_ids[0] if self.rule_ids else None

    @property
    def with_day(self) -> bool:
        """Incident trouvé dans l'historique : l'heure seule ne suffit pas, la date compte."""
        return self.context.origin == IncidentOrigin.BACKFILL

    @property
    def first_seen(self) -> datetime:
        return self.context.first_seen

    @property
    def last_seen(self) -> datetime:
        return self.context.last_seen

    @property
    def trigger(self) -> AlertFacts:
        return self.context.trigger

    @property
    def alerts(self) -> tuple[AlertFacts, ...]:
        return self.context.alerts

    @cached_property
    def events(self) -> list[OcsfEvent]:
        return [a.event for a in self.alerts if a.event is not None]

    def alert_with_rule(self, rule_id: str) -> AlertFacts | None:
        return next((a for a in self.alerts if rule_id in a.rule_ids), None)

    @cached_property
    def source_names(self) -> list[str]:
        names: list[str] = []
        for alert in self.alerts:
            name = clean(alert.source_name)
            if name and name not in names:
                names.append(name)
        return names

    @property
    def source_name(self) -> str:
        return self.source_names[0] if self.source_names else "la source"

    def title_of(self, alert: AlertFacts) -> str | None:
        return quoted(alert.title)

    # --- Qui, d'où ----------------------------------------------------------------

    @cached_property
    def ip(self) -> str | None:
        for alert in self.alerts:
            if alert.source_ip:
                return clean(alert.source_ip, 45)
        return None

    def country_of(self, ip: str | None) -> str | None:
        for event in self.events:
            endpoint = event.src_endpoint
            if endpoint is not None and endpoint.geo is not None and endpoint.ip == ip:
                return clean(endpoint.geo.country_name or endpoint.geo.country_code, 40)
        return None

    @cached_property
    def country(self) -> str | None:
        return self.country_of(self.ip)

    def phrase_of(self, ip: str | None) -> str | None:
        """« 198.51.100.23 (Pays-Bas) »."""
        if ip is None:
            return None
        country = self.country_of(ip)
        return f"{ip} ({country})" if country else ip

    @property
    def ip_phrase(self) -> str | None:
        return self.phrase_of(self.ip)

    @cached_property
    def bruteforce_ip(self) -> str | None:
        """L'adresse du brute force (et non la première adresse de l'incident)."""
        for alert in self.alerts:
            if alert.source_ip and (
                R_BRUTEFORCE in alert.rule_ids or R_BRUTEFORCE_SUCCESS in alert.rule_ids
            ):
                return clean(alert.source_ip, 45)
        return self.ip

    @cached_property
    def actor(self) -> str | None:
        for event in self.events:
            if event.actor is not None and not _is_auth_success(event) and event.actor.user:
                return clean(event.actor.user)
        for event in self.events:
            if event.actor is not None and event.actor.user:
                return clean(event.actor.user)
        return None

    @cached_property
    def used_credential(self) -> str | None:
        """La credential avec laquelle l'acteur a agi (`actor.credential_uid`), masquée."""
        for event in self.events:
            if event.actor is not None and event.actor.credential_uid:
                return credential_display(event.actor.credential_uid)
        return None

    # --- Sur quoi -----------------------------------------------------------------

    @cached_property
    def resource(self) -> ResourceView | None:
        for event in [self.trigger.event, *self.events]:
            if event is None or event.resource is None:
                continue
            name = clean(event.resource.name) or clean(event.resource.uid)
            if name:
                noun, feminine = resource_noun(event.resource.type)
                return ResourceView(name, noun, feminine, event.resource.visibility)
        return None

    @staticmethod
    def resource_of(event: OcsfEvent | None) -> ResourceView | None:
        if event is None or event.resource is None:
            return None
        name = clean(event.resource.name) or clean(event.resource.uid)
        if not name:
            return None
        noun, feminine = resource_noun(event.resource.type)
        return ResourceView(name, noun, feminine, event.resource.visibility)

    # --- Finding du déclencheur ---------------------------------------------------

    @property
    def trigger_event(self) -> OcsfEvent | None:
        return self.trigger.event

    def finding_event(self, finding_type: FindingType | None = None) -> OcsfEvent | None:
        for event in [self.trigger.event, *self.events]:
            if event is None or event.finding is None:
                continue
            if finding_type is None or finding_type in event.finding.types:
                return event
        return None

    @cached_property
    def finding_title(self) -> str | None:
        event = self.finding_event()
        return quoted(event.finding.title) if event and event.finding else None

    @cached_property
    def trigger_title(self) -> str:
        return quoted(self.trigger.title) or "« événement de sécurité »"

    @cached_property
    def file_path(self) -> str | None:
        event = self.finding_event()
        return clean(event.finding.file_path, PATH_MAX) if event and event.finding else None

    @cached_property
    def commit(self) -> str | None:
        event = self.finding_event()
        if event is None or event.finding is None or event.finding.commit_uid is None:
            return None
        commit = clean(event.finding.commit_uid, 40)
        return commit[:7] if commit and re.fullmatch(r"[0-9a-f]{7,40}", commit) else commit

    @cached_property
    def secret_event(self) -> OcsfEvent | None:
        return self.finding_event(FindingType.SECRET_EXPOSED)

    @cached_property
    def exposed_credential(self) -> str | None:
        event = self.secret_event
        if event is None or event.finding is None:
            return None
        return credential_display(event.finding.credential_uid)

    @cached_property
    def credential_kind(self) -> CredentialKind:
        event = self.secret_event
        finding = event.finding if event is not None else None
        return credential_kind(
            finding.credential_uid if finding else None, finding.title if finding else None
        )

    @property
    def validity(self) -> str | None:
        event = self.secret_event
        return event.finding.validity if event is not None and event.finding else None

    @property
    def source_severity(self) -> str | None:
        event = self.trigger_event
        return SOURCE_SEVERITY_LABELS.get(event.severity_id) if event is not None else None

    # --- Vulnérabilité ------------------------------------------------------------

    @cached_property
    def vuln_event(self) -> OcsfEvent | None:
        for event in [self.trigger.event, *self.events]:
            if event is not None and event.class_uid == OcsfClass.VULNERABILITY_FINDING:
                return event
        return None

    @cached_property
    def cve(self) -> str | None:
        event = self.vuln_event
        if event is None or event.finding is None or not event.finding.cve_uids:
            return None
        return event.finding.cve_uids[0]  # validé par l'OCSF : CVE-AAAA-NNNN

    @cached_property
    def cvss(self) -> float | None:
        event = self.vuln_event
        return event.finding.cvss_score if event is not None and event.finding else None

    @cached_property
    def package(self) -> str | None:
        event = self.vuln_event
        if event is None or event.finding is None:
            return None
        if event.finding.package is not None:
            return clean(event.finding.package.name)
        return None

    @cached_property
    def package_version(self) -> str | None:
        event = self.vuln_event
        if event is None or event.finding is None or event.finding.package is None:
            return None
        return clean(event.finding.package.version, 32)

    @cached_property
    def fixed_version(self) -> str | None:
        event = self.vuln_event
        if event is None or event.finding is None or event.finding.package is None:
            return None
        return clean(event.finding.package.fixed_in_version, 32)

    @property
    def package_phrase(self) -> str | None:
        """« sharp 0.32.5 »."""
        if self.package is None:
            return None
        return f"{self.package} {self.package_version}" if self.package_version else self.package

    @cached_property
    def kev_entry(self) -> KevEntry | None:
        return self.kev.get(self.cve) if self.cve else None

    # --- Volume et durée ----------------------------------------------------------

    @cached_property
    def bruteforce_alerts(self) -> list[AlertFacts]:
        return [a for a in self.alerts if R_BRUTEFORCE in a.rule_ids]

    @property
    def max_failures(self) -> int:
        """Le plus grand nombre d'échecs vu sur 5 minutes glissantes : un minimum garanti."""
        return max((a.event_count for a in self.bruteforce_alerts), default=0)

    @cached_property
    def bruteforce_target_name(self) -> str | None:
        """Le nom seul de la cible (« bastion-prod-01 »), pour un titre."""
        for alert in self.bruteforce_alerts:
            view = self.resource_of(alert.event)
            if view is not None:
                # Un numéro de compte seul ne dit rien : « compte cloud 412958307716 ».
                if view.noun.startswith("le compte"):
                    return f"{view.noun.removeprefix('le ')} {view.name}"
                return view.name
        return None

    @cached_property
    def bruteforce_target(self) -> str | None:
        """Ce que visent les échecs : la ressource, à défaut le compte essayé."""
        for alert in self.bruteforce_alerts:
            event = alert.event
            if event is not None and event.resource is not None:
                name = clean(event.resource.name) or clean(event.resource.uid)
                if name:
                    noun, _ = resource_noun(event.resource.type)
                    return f"{noun} {name}"
        for alert in self.bruteforce_alerts:
            event = alert.event
            if event is not None and event.actor is not None and event.actor.user:
                user = clean(event.actor.user)
                if user:
                    return f"le compte {user}"
        return None

    @cached_property
    def auth_success(self) -> AlertFacts | None:
        """Une connexion réussie reliée à l'incident : celle qui a déclenché R-BRUTEFORCE-SUCCESS
        en priorité, sinon une connexion depuis l'adresse du brute force."""
        for alert in self.alerts:
            if R_BRUTEFORCE_SUCCESS in alert.rule_ids:
                return alert
        for alert in self.alerts:
            if (
                _is_auth_success(alert.event)
                and alert.source_ip
                and alert.source_ip == self.bruteforce_ip
            ):
                return alert
        return None

    @cached_property
    def auth_success_user(self) -> str | None:
        alert = self.auth_success
        event = alert.event if alert is not None else None
        if event is None or event.actor is None:
            return None
        return clean(event.actor.user)

    @cached_property
    def exfiltration_event(self) -> OcsfEvent | None:
        return self.finding_event(FindingType.EXFILTRATION)

    @cached_property
    def activity_count(self) -> int | None:
        event = self.exfiltration_event
        return event.count if event is not None else None

    @cached_property
    def activity_window(self) -> tuple[datetime, datetime] | None:
        event = self.exfiltration_event
        if event is None or event.start_time is None or event.end_time is None:
            return None
        if event.end_time < event.start_time:
            return None
        return event.start_time, event.end_time

    @property
    def activity_duration(self) -> timedelta | None:
        window = self.activity_window
        return window[1] - window[0] if window else None

    def is_auth_failure_alert(self, alert: AlertFacts) -> bool:
        return alert.event is not None and is_auth_failure(alert.event)

    def later_alerts_with_rule(self, rule_id: str) -> list[AlertFacts]:
        return [a for a in self.context.others if rule_id in a.rule_ids]


# --- Faits observés (raisons hors règles) ------------------------------------------

FACTS: dict[str, Callable[[Facts], bool]] = {
    # L'incident a une sévérité : expliquer le niveau est toujours fondé.
    "fact:severity": lambda f: True,
    "fact:kev": lambda f: f.kev_entry is not None,
    "fact:not-kev": lambda f: f.cve is not None and f.kev_entry is None,
    "fact:fix-available": lambda f: f.fixed_version is not None,
    "fact:no-fix": lambda f: f.vuln_event is not None and f.fixed_version is None,
    "fact:auth-success": lambda f: f.auth_success is not None,
    "fact:no-auth-success": lambda f: f.bruteforce_ip is not None and f.auth_success is None,
    "fact:repeated": lambda f: len(f.bruteforce_alerts) >= 2,
    "fact:multi-source": lambda f: len(f.source_names) >= 2,
    "fact:public": lambda f: f.resource is not None and f.resource.visibility == "public",
    "fact:private": lambda f: f.resource is not None and f.resource.visibility == "private",
    "fact:active": lambda f: f.validity == "active",
    "fact:inactive": lambda f: f.validity == "inactive",
    "fact:actor": lambda f: f.actor is not None,
    "fact:credential": lambda f: f.used_credential is not None,
    "fact:volume": lambda f: f.activity_count is not None and f.activity_duration is not None,
    "fact:origin": lambda f: f.ip is not None,
}
