import { FileText, Sparkles, TriangleAlert } from "lucide-react";
import type { Severity } from "@/lib/severity";
import type { AiSummaryData } from "@/lib/view-types";

/** Teinte de la ligne d'impact : suit la sévérité de l'incident. */
const IMPACT_TONE: Record<Severity, string> = {
  critical: "bg-severity-critical/[0.06] text-severity-critical",
  warning: "bg-severity-warning/[0.06] text-severity-warning",
  info: "bg-severity-info/[0.06] text-severity-info",
  safe: "bg-severity-safe/[0.06] text-severity-safe",
};

interface AiSummaryProps {
  summary: AiSummaryData;
  severity: Severity;
  /** « Résumé IA » seulement quand le texte vient d'un modèle ; sinon « Résumé » (règles). */
  textSource: "template" | "llm";
}

/**
 * Résumé structuré comme un brief : ce qui s'est passé, l'impact, les données exposées.
 * Séparé par l'espacement uniquement (pas de bordures) ; le fond légèrement différencié
 * distingue le résumé du reste de la page. Tous les textes sont rendus comme du texte.
 */
export function AiSummary({ summary, severity, textSource }: AiSummaryProps) {
  const { happened, impact, exposed } = summary;
  const ai = textSource === "llm";
  const Icon = ai ? Sparkles : FileText;

  return (
    <section
      aria-labelledby="ai-summary-title"
      className="flex flex-col gap-6 rounded-card border border-line bg-white/[0.02] p-5"
    >
      <header className="flex items-center justify-between gap-3">
        <h2
          id="ai-summary-title"
          className="flex items-center gap-2 text-body-sm font-medium text-fg-secondary"
        >
          <Icon aria-hidden="true" className="size-4 text-fg" />
          {ai ? "Résumé IA" : "Résumé"}
        </h2>
        <p className="text-caption text-fg-secondary">
          {ai ? "Généré par ClearSOC AI" : "Rédigé par les règles de ClearSOC"}
        </p>
      </header>

      <div className="flex flex-col gap-2">
        <h3 className="text-caption font-medium uppercase tracking-wide text-fg-secondary">
          Ce qui s&apos;est passé
        </h3>
        <p className="text-body leading-[1.6] text-fg">{happened}</p>
      </div>

      <div className="flex flex-col gap-2">
        <h3 className="text-caption font-medium uppercase tracking-wide text-fg-secondary">
          Impact
        </h3>
        <p
          className={`flex items-start gap-2 rounded-control px-3 py-2 text-body-sm leading-[1.6] ${IMPACT_TONE[severity]}`}
        >
          <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          {impact}
        </p>
      </div>

      <div className="flex flex-col gap-2">
        <h3 className="text-caption font-medium uppercase tracking-wide text-fg-secondary">
          {exposed.heading}
        </h3>
        <ul className="flex flex-col gap-1 rounded-control bg-bg-well px-3 py-2 font-mono text-body-sm">
          {exposed.lines.map((line, i) => (
            <li key={`${i}-${line}`} className={i === 0 ? "text-fg" : "text-fg-secondary"}>
              {line}
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
