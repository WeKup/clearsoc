"""Provider Anthropic : stub. Même principe et mêmes garde-fous que `gemini.py`.

Aucune date n'est prévue en Phase 1 : `select.py` refuse de le choisir.
"""

from clearsoc_agents.llm.base import IncidentText, LLMProvider
from clearsoc_agents.llm.context import IncidentContext


class AnthropicProvider(LLMProvider):
    name = "anthropic"
    available = False

    async def generate_incident_text(self, context: IncidentContext) -> IncidentText:
        raise NotImplementedError("provider Anthropic non implémenté en Phase 1")
