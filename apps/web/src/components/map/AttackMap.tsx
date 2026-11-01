"use client";

import { useMemo, useState } from "react";
import { SEVERITY_RANK } from "@/lib/severity";
import {
  attacks as allAttacks,
  DEMO_NOW,
  PERIOD_HOURS,
  type AttackType,
  type Period,
} from "@/lib/demo/attacks";
import { AttackCanvas } from "./AttackCanvas";
import { AttackPanel } from "./AttackPanel";
import { FilterGroup, type FilterOption } from "@/components/molecules/FilterGroup";

type TypeFilter = "all" | AttackType;
type SeverityFilter = "all" | "critical" | "warning";

const PERIODS: FilterOption<Period>[] = [
  { value: "24h", label: "24 h" },
  { value: "7d", label: "7 j" },
  { value: "30d", label: "30 j" },
];

const TYPES: FilterOption<TypeFilter>[] = [
  { value: "all", label: "Tous" },
  { value: "brute-force", label: "Brute force" },
  { value: "scan", label: "Scan" },
  { value: "ddos", label: "DDoS" },
  { value: "api-abuse", label: "Abus API" },
];

const SEVERITIES: FilterOption<SeverityFilter>[] = [
  { value: "all", label: "Toutes" },
  { value: "critical", label: "Critique" },
  { value: "warning", label: "Attention" },
];

/** Pleine hauteur sous le header, sans scroll de page : filtres, carte, panneau latéral. */
export function AttackMap() {
  const [period, setPeriod] = useState<Period>("7d");
  const [type, setType] = useState<TypeFilter>("all");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [highlightedId, setHighlightedId] = useState<string | null>(null);
  const [activeIds, setActiveIds] = useState<string[]>([]);

  const attacks = useMemo(() => {
    const since = new Date(DEMO_NOW).getTime() - PERIOD_HOURS[period] * 3_600_000;
    return allAttacks
      .filter(
        (a) =>
          new Date(a.at).getTime() >= since &&
          (type === "all" || a.type === type) &&
          (severity === "all" || a.severity === severity),
      )
      .sort(
        (a, b) =>
          SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.at.localeCompare(a.at),
      );
  }, [period, type, severity]);

  // Si le filtre retire l'attaque survolée, la mise en avant tombe d'elle-même.
  const activeHighlight = attacks.some((a) => a.id === highlightedId) ? highlightedId : null;

  return (
    <div className="flex h-[calc(100dvh-3.5rem)] flex-col gap-3 overflow-hidden px-4 pb-4 sm:px-6">
      <div
        role="toolbar"
        aria-label="Filtres de la carte"
        className="flex shrink-0 items-center gap-6 overflow-x-auto pb-1"
      >
        <FilterGroup label="Période" options={PERIODS} value={period} onChange={setPeriod} />
        <FilterGroup label="Type" options={TYPES} value={type} onChange={setType} />
        <FilterGroup label="Sévérité" options={SEVERITIES} value={severity} onChange={setSeverity} />
      </div>

      <div className="grid min-h-0 flex-1 grid-rows-[minmax(0,1fr)_minmax(0,40%)] gap-4 lg:grid-cols-[minmax(0,1fr)_340px] lg:grid-rows-1">
        <div className="min-h-0 min-w-0">
          <AttackCanvas
            attacks={attacks}
            highlightedId={activeHighlight}
            onActiveChange={setActiveIds}
          />
        </div>
        <AttackPanel
          attacks={attacks}
          highlightedId={activeHighlight}
          activeIds={activeIds}
          onHighlight={setHighlightedId}
        />
      </div>
    </div>
  );
}
