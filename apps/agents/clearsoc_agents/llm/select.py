"""Choix du provider, repli sur `template` et disjoncteur.

- **Sélection** par `LLM_PROVIDER` (défaut `template`). Un provider inconnu ou pas encore
  disponible (stub) est refusé au démarrage, jamais découvert au premier incident.
- **Repli** : toute erreur du provider (réseau, quota, sortie invalide, délai dépassé) donne le
  texte `template`. Le pipeline ne dépend jamais du LLM.
- **Disjoncteur** : une 429 « quota » l'ouvre aussitôt, pour la durée annoncée par le provider
  (`retry_after`) ou `quota_cooldown`. Elle n'est jamais réessayée en boucle. Après
  `failure_threshold` échecs consécutifs d'un autre type, il s'ouvre pour `cooldown`. Ouvert,
  il ne laisse passer aucun appel. À l'échéance, un seul appel d'essai : succès → fermé,
  échec → rouvert.
- **Politique de données** (`allowed`) : décide, incident par incident, si le provider peut
  être appelé (par exemple : niveau gratuit d'un fournisseur limité aux sources de démo).
"""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from pydantic import ValidationError

from clearsoc_agents.llm.anthropic import AnthropicProvider
from clearsoc_agents.llm.base import IncidentText, LLMProvider, ProviderError, QuotaExceededError
from clearsoc_agents.llm.context import IncidentContext
from clearsoc_agents.llm.gemini import GeminiProvider
from clearsoc_agents.llm.template import TemplateProvider
from clearsoc_shared.enums import TextSource

log = logging.getLogger("clearsoc.agents.llm")

PROVIDERS: dict[str, type[LLMProvider]] = {
    "template": TemplateProvider,
    "gemini": GeminiProvider,
    "anthropic": AnthropicProvider,
}


class LLMConfigError(RuntimeError):
    pass


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half-open"


Clock = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(UTC)


class CircuitBreaker:
    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown: timedelta = timedelta(minutes=5),
        quota_cooldown: timedelta = timedelta(hours=1),
        clock: Clock = _utcnow,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown = cooldown
        self.quota_cooldown = quota_cooldown
        self._clock = clock
        self._failures = 0
        self._open_until: datetime | None = None
        self._trial = False

    @property
    def state(self) -> BreakerState:
        if self._open_until is None:
            return BreakerState.CLOSED
        if self._clock() < self._open_until:
            return BreakerState.OPEN
        return BreakerState.HALF_OPEN

    def allow(self) -> bool:
        """Un appel peut-il partir ? En demi-ouverture, un seul essai à la fois."""
        state = self.state
        if state is BreakerState.CLOSED:
            return True
        if state is BreakerState.HALF_OPEN and not self._trial:
            self._trial = True
            return True
        return False

    def success(self) -> None:
        self._failures = 0
        self._open_until = None
        self._trial = False

    def failure(self) -> None:
        self._failures += 1
        if self._trial or self._failures >= self.failure_threshold:
            self._open(self.cooldown)

    def quota(self, retry_after_seconds: float | None) -> None:
        wait = (
            timedelta(seconds=retry_after_seconds)
            if retry_after_seconds and retry_after_seconds > 0
            else self.quota_cooldown
        )
        self._open(max(wait, self.cooldown))

    def _open(self, duration: timedelta) -> None:
        self._open_until = self._clock() + duration
        self._trial = False


@dataclass(frozen=True)
class GeneratedText:
    text: IncidentText
    source: TextSource
    provider: str
    # Pourquoi le texte vient de `template` alors qu'un autre provider est configuré.
    fallback_reason: str | None = None


def always_allowed(context: IncidentContext) -> bool:
    return True


class TextGenerator:
    """Le provider configuré, avec repli sur `template` et disjoncteur. Ne lève jamais."""

    def __init__(
        self,
        provider: LLMProvider,
        *,
        fallback: TemplateProvider | None = None,
        breaker: CircuitBreaker | None = None,
        allowed: Callable[[IncidentContext], bool] = always_allowed,
        timeout_seconds: float = 20.0,
    ) -> None:
        self.provider = provider
        self.fallback = fallback or (
            provider if isinstance(provider, TemplateProvider) else TemplateProvider()
        )
        self.breaker = breaker or CircuitBreaker()
        self.allowed = allowed
        self.timeout_seconds = timeout_seconds

    async def generate(self, context: IncidentContext) -> GeneratedText:
        if self.provider is self.fallback:
            return self._template(context, None)
        if not self.allowed(context):
            return self._template(context, "politique de données")
        if not self.breaker.allow():
            return self._template(context, "disjoncteur ouvert")
        try:
            async with asyncio.timeout(self.timeout_seconds):
                text = await self.provider.generate_incident_text(context)
            # Revalidation : un provider ne peut pas contourner le schéma strict.
            text = IncidentText.model_validate(text.model_dump())
        except QuotaExceededError as exc:
            self.breaker.quota(exc.retry_after_seconds)
            log.warning("Quota du provider atteint, disjoncteur ouvert (%s)", self.provider.name)
            return self._template(context, "quota")
        except (ProviderError, ValidationError, TimeoutError) as exc:
            self.breaker.failure()
            log.warning("Provider en échec, repli sur template (%s)", type(exc).__name__)
            return self._template(context, type(exc).__name__)
        self.breaker.success()
        return GeneratedText(text, TextSource.LLM, self.provider.name)

    def _template(self, context: IncidentContext, reason: str | None) -> GeneratedText:
        text = self.fallback.render(context).text
        return GeneratedText(text, TextSource.TEMPLATE, self.fallback.name, reason)


def provider_named(name: str) -> LLMProvider:
    """Le provider de `LLM_PROVIDER`. Refuse un nom inconnu ou un provider pas encore prêt."""
    cls = PROVIDERS.get(name.strip().lower() or "template")
    if cls is None:
        raise LLMConfigError(
            "LLM_PROVIDER inconnu : valeurs possibles " + ", ".join(sorted(PROVIDERS))
        )
    if not cls.available:
        raise LLMConfigError(
            f"LLM_PROVIDER={cls.name} n'est pas encore disponible ; utilisez template"
        )
    return cls()


def build_text_generator(name: str = "template") -> TextGenerator:
    return TextGenerator(provider_named(name))
