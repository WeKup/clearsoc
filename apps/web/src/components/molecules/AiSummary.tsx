import { Sparkles } from "lucide-react";

/** Résumé généré par l'IA : ce qui s'est passé, pourquoi c'est critique, quel impact. */
export function AiSummary({ summary }: { summary: string }) {
  return (
    <section
      aria-labelledby="ai-summary-title"
      className="rounded-card border border-line bg-bg-elevated p-5"
    >
      <h2
        id="ai-summary-title"
        className="flex items-center gap-2 text-body-sm font-medium text-fg-secondary"
      >
        <Sparkles aria-hidden="true" className="size-4 text-fg" />
        Résumé IA
      </h2>
      <p className="mt-3 text-body text-fg">{summary}</p>
    </section>
  );
}
