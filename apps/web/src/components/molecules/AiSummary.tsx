import { Sparkles, TriangleAlert } from "lucide-react";
import type { AiSummaryData } from "@/lib/demo/incident-4821";

/**
 * Résumé généré par l'IA, structuré comme un brief : ce qui s'est passé, l'impact,
 * les données exposées. Séparé par l'espacement uniquement (pas de bordures) ;
 * le fond légèrement différencié distingue le contenu IA du reste de la page.
 */
export function AiSummary({ summary }: { summary: AiSummaryData }) {
  const { happened, impact, exposed } = summary;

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
          <Sparkles aria-hidden="true" className="size-4 text-fg" />
          Résumé IA
        </h2>
        <p className="text-caption text-fg-secondary">Généré par ClearSOC AI</p>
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
        <p className="flex items-start gap-2 rounded-control bg-severity-critical/[0.06] px-3 py-2 text-body-sm leading-[1.6] text-severity-critical">
          <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          {impact}
        </p>
      </div>

      <div className="flex flex-col gap-2">
        <h3 className="text-caption font-medium uppercase tracking-wide text-fg-secondary">
          Données exposées
        </h3>
        <dl className="flex flex-col gap-1 rounded-control bg-bg-well px-3 py-2 font-mono text-body-sm">
          <div className="flex flex-wrap gap-x-3">
            <dt className="sr-only">Bucket</dt>
            <dd className="text-fg">{exposed.bucket}</dd>
          </div>
          <div className="flex flex-wrap gap-x-3">
            <dt className="sr-only">Objets lus</dt>
            <dd className="text-fg-secondary">
              {exposed.objects} objets lus en {exposed.window}
            </dd>
          </div>
        </dl>
      </div>
    </section>
  );
}
