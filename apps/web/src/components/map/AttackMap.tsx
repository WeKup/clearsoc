"use client";

import { useMemo, useState } from "react";
import { Pause, Play } from "lucide-react";
import { SEVERITY_RANK } from "@/lib/severity";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { api } from "@/lib/api/browser";
import { loadAttacks } from "@/lib/api/loaders";
import { incidentEvent, useLive } from "@/lib/realtime/live";
import { PERIOD_HOURS, type Attack, type AttackType, type Period } from "@/lib/attack-types";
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
interface AttackMapProps {
  /** Attaques de l'API (500 au plus, les plus récentes d'abord). */
  attacks: Attack[];
  /** Heure du serveur : les périodes (24 h, 7 j, 30 j) se comptent depuis elle. */
  now: string;
}

/** Pleine hauteur sous le header, sans scroll de page : filtres, carte, panneau latéral. */
export function AttackMap(initial: AttackMapProps) {
  // Pas d'événement « attaque » dans le flux : /attacks est relu quand un incident change.
  const { attacks: allAttacks, now } = useLive(initial, () => loadAttacks(api.get), incidentEvent);
  const [period, setPeriod] = useState<Period>("7d");
  const [type, setType] = useState<TypeFilter>("all");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [highlightedId, setHighlightedId] = useState<string | null>(null);
  const [activeIds, setActiveIds] = useState<string[]>([]);
  // prefers-reduced-motion : on démarre en pause, mais l'utilisateur peut relancer l'animation.
  const reducedMotion = usePrefersReducedMotion();
  const [pausedByUser, setPausedByUser] = useState<boolean | null>(null);
  const paused = pausedByUser ?? reducedMotion;

  const attacks = useMemo(() => {
    const since = new Date(now).getTime() - PERIOD_HOURS[period] * 3_600_000;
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
  }, [allAttacks, now, period, type, severity]);

  // Si le filtre retire l'attaque survolée, la mise en avant tombe d'elle-même.
  const activeHighlight = attacks.some((a) => a.id === highlightedId) ? highlightedId : null;

  return (
    <div className="flex h-[calc(100dvh-3.5rem)] flex-col gap-3 overflow-hidden px-4 pb-4 sm:px-6">
      <h1 className="sr-only">Carte des attaques</h1>
      <div
        role="group"
        aria-label="Filtres de la carte"
        className="flex shrink-0 items-center gap-6 overflow-x-auto pb-1"
      >
        <FilterGroup label="Période" options={PERIODS} value={period} onChange={setPeriod} />
        <FilterGroup label="Type" options={TYPES} value={type} onChange={setType} />
        <FilterGroup label="Sévérité" options={SEVERITIES} value={severity} onChange={setSeverity} />
        {/* WCAG 2.2.2 : une animation qui dure plus de 5 s doit pouvoir être mise en pause. */}
        <button
          type="button"
          onClick={() => setPausedByUser(!paused)}
          className="ml-auto inline-flex shrink-0 items-center gap-1.5 rounded-control px-2.5 py-1 text-body-sm font-medium text-fg-secondary transition-[color,background-color,transform] duration-micro ease-out hover:bg-white/[0.03] hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 active:scale-[0.98]"
        >
          {paused ? (
            <Play aria-hidden="true" className="size-3.5" />
          ) : (
            <Pause aria-hidden="true" className="size-3.5" />
          )}
          {paused ? "Reprendre l'animation" : "Mettre en pause l'animation"}
        </button>
      </div>

      <div className="grid min-h-0 flex-1 grid-rows-[minmax(0,1fr)_minmax(0,40%)] gap-4 lg:grid-cols-[minmax(0,1fr)_340px] lg:grid-rows-1">
        <div className="min-h-0 min-w-0">
          <AttackCanvas
            attacks={attacks}
            highlightedId={activeHighlight}
            onActiveChange={setActiveIds}
            paused={paused}
          />
        </div>
        <AttackPanel
          attacks={attacks}
          highlightedId={activeHighlight}
          activeIds={activeIds}
          onHighlight={setHighlightedId}
        />
      </div>
      {/* Licence DB-IP Lite (CC BY 4.0) : lien exigé là où les résultats sont affichés. */}
      <p className="shrink-0 text-caption text-fg-secondary">
        <a
          href="https://db-ip.com"
          target="_blank"
          rel="noopener noreferrer"
          className="rounded-badge underline-offset-2 transition-colors duration-micro ease-out hover:text-fg hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
        >
          IP Geolocation by DB-IP
        </a>
      </p>
    </div>
  );
}
