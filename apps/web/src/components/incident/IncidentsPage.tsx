"use client";

import { useState } from "react";
import { Badge } from "@/components/atoms/Badge";
import { FilterGroup, type FilterOption } from "@/components/molecules/FilterGroup";
import type { Incident } from "@/components/molecules/IncidentCard";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import { api } from "@/lib/api/browser";
import { loadIncidents } from "@/lib/api/loaders";
import { incidentEvent, useLive } from "@/lib/realtime/live";
import type { Severity } from "@/lib/severity";

type SeverityFilter = "all" | Severity;

const FILTERS: FilterOption<SeverityFilter>[] = [
  { value: "all", label: "Toutes" },
  { value: "critical", label: "Critique" },
  { value: "warning", label: "Attention" },
  { value: "info", label: "Info" },
];

interface IncidentsPageProps {
  incidents: Incident[];
  /** Nombre total côté serveur (peut dépasser la liste chargée). */
  total: number;
  /** La liste chargée s'arrête avant la fin : l'écran le dit. */
  truncated: boolean;
}

export function IncidentsPage(initial: IncidentsPageProps) {
  const { incidents, total, truncated } = useLive(initial, () => loadIncidents(api.get), incidentEvent);
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const shown = severity === "all" ? incidents : incidents.filter((i) => i.severity === severity);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <header className="flex flex-col gap-4">
        <div className="flex items-center gap-3">
          <h1 className="text-title font-semibold text-fg sm:text-heading">Incidents</h1>
          <Badge className="bg-white/[0.06] font-mono text-fg-secondary tabular-nums">
            <span className="sr-only">Total : </span>
            {total}
          </Badge>
        </div>
        <div className="overflow-x-auto">
          <FilterGroup label="Sévérité" options={FILTERS} value={severity} onChange={setSeverity} />
        </div>
      </header>

      {/* Annonce le résultat du filtre aux lecteurs d'écran. */}
      <p role="status" className="sr-only">
        {shown.length} {shown.length > 1 ? "incidents affichés" : "incident affiché"}
      </p>

      {shown.length === 0 ? (
        <p className="py-12 text-center text-body-sm text-fg-secondary">
          Aucun incident ne correspond à ce filtre.
        </p>
      ) : (
        <section aria-label="Liste des incidents">
          <IncidentFeed incidents={shown} hrefBase="/incidents" label="Incidents" />
        </section>
      )}
      {truncated ? (
        <p className="text-center text-body-sm text-fg-secondary">
          Les {incidents.length} incidents les plus récents sont affichés sur {total}.
        </p>
      ) : null}
    </div>
  );
}
