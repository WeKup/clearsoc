"use client";

import { useState } from "react";
import { EntranceProvider } from "@/components/EntranceProvider";
import { Badge } from "@/components/atoms/Badge";
import { FilterGroup, type FilterOption } from "@/components/molecules/FilterGroup";
import type { Incident } from "@/components/molecules/IncidentCard";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import type { Severity } from "@/lib/severity";

type SeverityFilter = "all" | Severity;

const FILTERS: FilterOption<SeverityFilter>[] = [
  { value: "all", label: "Toutes" },
  { value: "critical", label: "Critique" },
  { value: "warning", label: "Attention" },
  { value: "info", label: "Info" },
];

export function IncidentsPage({ incidents }: { incidents: Incident[] }) {
  return (
    <EntranceProvider pageKey="incidents">
      <IncidentsContent incidents={incidents} />
    </EntranceProvider>
  );
}

function IncidentsContent({ incidents }: { incidents: Incident[] }) {
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const shown = severity === "all" ? incidents : incidents.filter((i) => i.severity === severity);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <header className="flex flex-col gap-4">
        <div className="flex items-center gap-3">
          <h1 className="text-title font-semibold text-fg sm:text-heading">Incidents</h1>
          <Badge className="bg-white/[0.06] font-mono text-fg-secondary tabular-nums">
            <span className="sr-only">Total : </span>
            {incidents.length}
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
    </div>
  );
}
