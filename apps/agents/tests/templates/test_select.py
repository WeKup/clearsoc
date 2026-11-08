"""Sélection du provider, repli sur `template` et disjoncteur."""

from datetime import UTC, datetime, timedelta

import pytest

from clearsoc_agents.llm.anthropic import AnthropicProvider
from clearsoc_agents.llm.base import (
    IncidentText,
    LLMProvider,
    ProviderError,
    QuotaExceededError,
)
from clearsoc_agents.llm.context import IncidentContext
from clearsoc_agents.llm.gemini import GeminiProvider
from clearsoc_agents.llm.select import (
    BreakerState,
    CircuitBreaker,
    LLMConfigError,
    TextGenerator,
    build_text_generator,
    provider_named,
)
from clearsoc_agents.llm.template import TemplateProvider
from clearsoc_shared.enums import TextSource
from templates_support import alert_of, context_of, secret_event

CONTEXT = context_of(alert_of(secret_event()))
TEMPLATE_TEXT = TemplateProvider().render(CONTEXT).text


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


class FakeProvider(LLMProvider):
    """Un provider qui échoue selon un scénario, et compte ses appels."""

    name = "fake"

    def __init__(self, *outcomes: BaseException | IncidentText) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    async def generate_incident_text(self, context: IncidentContext) -> IncidentText:
        self.calls += 1
        outcome = self.outcomes.pop(0) if self.outcomes else TEMPLATE_TEXT
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _generator(provider: LLMProvider, clock: Clock, **kwargs: object) -> TextGenerator:
    breaker = CircuitBreaker(
        failure_threshold=3,
        cooldown=timedelta(minutes=5),
        quota_cooldown=timedelta(hours=1),
        clock=clock,
    )
    return TextGenerator(provider, breaker=breaker, **kwargs)  # type: ignore[arg-type]


async def test_a_working_provider_gives_an_llm_text() -> None:
    generator = _generator(FakeProvider(TEMPLATE_TEXT), Clock())
    result = await generator.generate(CONTEXT)
    assert (result.source, result.provider) == (TextSource.LLM, "fake")


async def test_quota_opens_the_breaker_at_once_and_is_never_retried_in_a_loop() -> None:
    clock = Clock()
    provider = FakeProvider(QuotaExceededError(retry_after_seconds=1800))
    generator = _generator(provider, clock)

    first = await generator.generate(CONTEXT)
    assert (first.source, first.fallback_reason) == (TextSource.TEMPLATE, "quota")
    assert first.text == TEMPLATE_TEXT
    assert generator.breaker.state is BreakerState.OPEN
    for _ in range(20):  # 20 incidents pendant la coupure : aucun appel au provider
        assert (await generator.generate(CONTEXT)).fallback_reason == "disjoncteur ouvert"
    assert provider.calls == 1

    clock.advance(minutes=29)
    assert generator.breaker.state is BreakerState.OPEN  # retry_after respecté (30 min)
    clock.advance(minutes=2)
    assert (await generator.generate(CONTEXT)).source is TextSource.LLM  # essai, réussi
    assert generator.breaker.state is BreakerState.CLOSED
    assert provider.calls == 2


async def test_quota_without_retry_after_uses_the_quota_cooldown() -> None:
    clock = Clock()
    generator = _generator(FakeProvider(QuotaExceededError()), clock)
    await generator.generate(CONTEXT)
    clock.advance(minutes=59)
    assert generator.breaker.state is BreakerState.OPEN
    clock.advance(minutes=2)
    assert generator.breaker.state is BreakerState.HALF_OPEN


async def test_repeated_failures_open_the_breaker() -> None:
    clock = Clock()
    provider = FakeProvider(*(ProviderError("réseau") for _ in range(3)))
    generator = _generator(provider, clock)
    for _ in range(3):
        result = await generator.generate(CONTEXT)
        assert (result.source, result.fallback_reason) == (TextSource.TEMPLATE, "ProviderError")
    assert generator.breaker.state is BreakerState.OPEN
    await generator.generate(CONTEXT)
    assert provider.calls == 3


async def test_a_failed_trial_reopens_the_breaker() -> None:
    clock = Clock()
    provider = FakeProvider(*(ProviderError("réseau") for _ in range(4)))
    generator = _generator(provider, clock)
    for _ in range(3):
        await generator.generate(CONTEXT)
    clock.advance(minutes=6)
    assert generator.breaker.state is BreakerState.HALF_OPEN
    await generator.generate(CONTEXT)  # l'essai échoue
    assert generator.breaker.state is BreakerState.OPEN
    assert provider.calls == 4


async def test_an_invalid_output_falls_back_to_template() -> None:
    broken = TEMPLATE_TEXT.model_construct(  # contourne la validation, comme un LLM fantaisiste
        summary=TEMPLATE_TEXT.summary,
        reasoning=["None"],
        playbook=TEMPLATE_TEXT.playbook,
    )
    generator = _generator(FakeProvider(broken), Clock())
    result = await generator.generate(CONTEXT)
    assert (result.source, result.fallback_reason) == (TextSource.TEMPLATE, "ValidationError")
    assert result.text == TEMPLATE_TEXT


async def test_a_slow_provider_falls_back_to_template() -> None:
    import asyncio

    class Slow(FakeProvider):
        async def generate_incident_text(self, context: IncidentContext) -> IncidentText:
            await asyncio.sleep(5)
            return TEMPLATE_TEXT

    generator = _generator(Slow(), Clock(), timeout_seconds=0.05)
    result = await generator.generate(CONTEXT)
    assert (result.source, result.fallback_reason) == (TextSource.TEMPLATE, "TimeoutError")


async def test_the_data_policy_keeps_the_provider_away() -> None:
    provider = FakeProvider()
    generator = _generator(provider, Clock(), allowed=lambda context: False)
    result = await generator.generate(CONTEXT)
    assert (result.source, result.fallback_reason) == (TextSource.TEMPLATE, "politique de données")
    assert provider.calls == 0


async def test_template_is_the_default_and_needs_nothing() -> None:
    generator = build_text_generator()
    result = await generator.generate(CONTEXT)
    assert (result.source, result.provider, result.fallback_reason) == (
        TextSource.TEMPLATE,
        "template",
        None,
    )


@pytest.mark.parametrize("name", ["gemini", "anthropic", "ollama", "openai"])
def test_unavailable_or_unknown_providers_are_refused_at_startup(name: str) -> None:
    with pytest.raises(LLMConfigError):
        provider_named(name)


@pytest.mark.parametrize("cls", [GeminiProvider, AnthropicProvider])
async def test_stubs_raise_not_implemented(cls: type[LLMProvider]) -> None:
    with pytest.raises(NotImplementedError):
        await cls().generate_incident_text(CONTEXT)
