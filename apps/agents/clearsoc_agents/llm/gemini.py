"""Provider Gemini : non implémenté. Axe d'amélioration, hors de la Phase 1.

S'il est écrit un jour, il sera activé par `LLM_PROVIDER=gemini` et `GEMINI_API_KEY`, avec le
modèle lu dans
`GEMINI_MODEL` (vérifié dans la documentation officielle au moment de l'écrire). Avec
`GEMINI_TIER=free`, il ne servira qu'aux sources `is_demo`. Les garde-fous de la spec (3 bis)
s'appliqueront : contexte masqué (`masking.py`) et délimité, aucune fonction, sortie validée par
`IncidentText`, repli sur `template`.

En attendant, la classe existe et refuse de travailler : `select.py` refuse de la choisir.
"""

from clearsoc_agents.llm.base import IncidentText, LLMProvider
from clearsoc_agents.llm.context import IncidentContext


class GeminiProvider(LLMProvider):
    name = "gemini"
    available = False

    async def generate_incident_text(self, context: IncidentContext) -> IncidentText:
        raise NotImplementedError("fournisseur Gemini non implémenté (axe d'amélioration)")
