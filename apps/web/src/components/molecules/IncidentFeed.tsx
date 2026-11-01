import { Fragment } from "react";
import { SEVERITY_RANK } from "@/lib/severity";
import { IncidentCard, type Incident } from "./IncidentCard";

interface IncidentFeedProps {
  incidents: Incident[];
  /** Préfixe des liens de détail : `${hrefBase}/${incident.id}`. */
  hrefBase: string;
  /** Nom accessible du feed. */
  label: string;
  /** Rang de départ pour l'animation d'entrée (décale le feed après les sections du dessus). */
  startIndex?: number;
}

/**
 * Feed trié par sévérité puis date (récent d'abord).
 * Un séparateur très fin (1px, blanc 3 %) marque chaque changement de sévérité,
 * par exemple entre le dernier Critique et le premier Attention.
 */
export function IncidentFeed({ incidents, hrefBase, label, startIndex = 0 }: IncidentFeedProps) {
  const sorted = [...incidents].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      b.detectedAt.localeCompare(a.detectedAt),
  );

  return (
    <div role="feed" aria-label={label} className="grid grid-cols-1 gap-3 lg:grid-cols-2">
      {sorted.map((incident, i) => {
        const previous = sorted[i - 1];
        const severityChanged = previous && previous.severity !== incident.severity;
        return (
          <Fragment key={incident.id}>
            {severityChanged ? (
              // Purement visuel : un feed ne contient que des <article> pour les lecteurs d'écran.
              <div aria-hidden="true" className="col-span-full border-b border-b-white/[0.03]" />
            ) : null}
            <IncidentCard
              incident={incident}
              href={`${hrefBase}/${incident.id}`}
              index={startIndex + i}
              position={i + 1}
              total={sorted.length}
            />
          </Fragment>
        );
      })}
    </div>
  );
}
