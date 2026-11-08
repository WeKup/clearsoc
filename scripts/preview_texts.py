"""Afficher tous les textes d'incident produits par les templates, pour les relire d'un coup.

    uv run python -m scripts.preview_texts               # affiche, et écrit le fichier
    uv run python -m scripts.preview_texts --no-write    # affiche seulement

Chaque scénario de `scripts/scenarios/` est rejoué hors ligne (Triage puis Analyst, en mémoire,
avec les vraies règles), puis chaque incident passe par le provider `template`. Le même
contenu est écrit dans `docs/phase1/preview-textes.md`. Ni base, ni Redis, ni réseau.

Entre crochets, devant chaque raison : son fondement (la règle déclenchée, ou le fait observé).
Il n'est pas affiché dans l'interface.
"""

import argparse
import sys
from pathlib import Path

from clearsoc_agents.llm.context import IncidentContext
from clearsoc_agents.llm.kev import load_kev
from clearsoc_agents.llm.templates import _fr as fr
from scripts.scenarios import all_scenarios
from scripts.scenarios.offline import OfflineIncident, replay

OUTPUT = Path(__file__).resolve().parents[1] / "docs/phase1/preview-textes.md"
_SEVERITY = {"critical": "Critique", "warning": "Attention", "info": "Info", "safe": "Sain"}


def _incident(item: OfflineIncident) -> list[str]:
    context: IncidentContext = item.context
    text = item.rendered.text
    summary = text.summary
    sources = ", ".join(dict.fromkeys(a.source_name for a in context.alerts))
    lines = [
        f"### {item.public_id} · {_SEVERITY[context.severity.value]} · {text.title}",
        "",
        f"Titre brut de la source (alerte déclencheuse) : {context.trigger.title}",
        "",
        f"Template : `{item.rendered.template}` · règles : {', '.join(context.rule_ids)} · "
        f"{fr.plural(context.alert_count, 'alerte')} · sources : {sources} · détecté le "
        f"{fr.timestamp_utc(context.first_seen)}",
        "",
        "**Ce qui s'est passé**",
        "",
        summary.happened,
        "",
        "**Impact**",
        "",
        summary.impact,
        "",
        f"**{summary.exposed.heading}**",
        "",
        "```",
        *summary.exposed.lines,
        "```",
        "",
        "**Pourquoi c'est suspect**",
        "",
    ]
    for n, (basis, reason) in enumerate(
        zip(item.rendered.reason_basis, text.reasoning, strict=True), start=1
    ):
        lines.append(f"{n}. [{basis}] {reason}")
    lines += ["", "**Playbook**", ""]
    for n, step in enumerate(text.playbook, start=1):
        lines.append(f"{n}. **{step.title}** — {step.description}")
    lines.append("")
    return lines


def render() -> str:
    kev = load_kev()
    out = [
        "# Aperçu des textes d'incident (provider `template`)",
        "",
        "> Généré par `uv run python -m scripts.preview_texts`. Ne pas modifier à la main.",
        f"> Catalogue CISA KEV : instantané {kev.version} (publié le {fr.day_year(kev.released)}).",
        "",
    ]
    for scenario in all_scenarios():
        incidents = replay(scenario)
        out += [f"## Scénario `{scenario.name}`", "", scenario.description, ""]
        if not incidents:
            out += ["Aucun incident : seules des alertes d'information ont été produites.", ""]
        for item in incidents:
            out += _incident(item)
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-write", action="store_true", help="ne pas écrire le fichier")
    args = parser.parse_args(argv)
    content = render()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(content)
    if not args.no_write:
        OUTPUT.write_text(content, encoding="utf-8", newline="\n")
        print(f"Écrit dans {OUTPUT.relative_to(OUTPUT.parents[2])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
