"""Provider `template` : le défaut, sans réseau ni clé. Rien ne sort de la machine.

Il est synchrone au fond (`render`) : l'Analyst l'appelle dans la transaction qui crée
l'incident, qui est donc complet dès sa création. `generate_incident_text` est l'interface
commune aux providers, utilisée par la sélection et le repli (`select.py`).
"""

from clearsoc_agents.llm.base import IncidentText, LLMProvider
from clearsoc_agents.llm.context import IncidentContext
from clearsoc_agents.llm.kev import KevCatalog
from clearsoc_agents.llm.templates import render_text
from clearsoc_agents.llm.templates._common import Rendered
from clearsoc_agents.llm.templates._facts import Facts


class TemplateProvider(LLMProvider):
    name = "template"

    def __init__(self, kev: KevCatalog | None = None) -> None:
        self._kev = kev

    def render(self, context: IncidentContext) -> Rendered:
        """Le texte, le template retenu et le fondement de chaque raison. Ne lève jamais."""
        return render_text(Facts(context, self._kev))

    async def generate_incident_text(self, context: IncidentContext) -> IncidentText:
        return self.render(context).text
