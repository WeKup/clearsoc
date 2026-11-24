"use client";

import { ArrowRight } from "lucide-react";
import { SeverityBadge } from "@/components/molecules/SeverityBadge";
import { cn } from "@/lib/cn";
import { formatTimestampUtc } from "@/lib/format";
import type { Attack } from "@/lib/attack-types";

interface AttackPanelProps {
  attacks: Attack[];
  highlightedId: string | null;
  /** Attaques en train de s'animer sur la carte : leur ligne pulse. */
  activeIds: string[];
  onHighlight: (id: string | null) => void;
}

/** Liste des attaques en cours. Survol ou focus d'une ligne = mise en avant sur la carte. */
export function AttackPanel({ attacks, highlightedId, activeIds, onHighlight }: AttackPanelProps) {
  return (
    <aside
      aria-labelledby="attack-panel-title"
      className="flex min-h-0 flex-col rounded-card border border-line bg-bg-elevated"
    >
      <header className="flex items-baseline justify-between gap-3 px-4 pb-3 pt-4">
        <h2 id="attack-panel-title" className="text-subtitle font-semibold text-fg">
          Attaques détectées
        </h2>
        <p className="font-mono text-caption text-fg-secondary" aria-live="polite">
          {attacks.length}
          <span className="sr-only"> {attacks.length > 1 ? "attaques affichées" : "attaque affichée"}</span>
        </p>
      </header>

      {attacks.length === 0 ? (
        <p className="px-4 pb-4 text-body-sm text-fg-secondary">
          Aucune attaque ne correspond à ces filtres.
        </p>
      ) : (
        <ul className="flex min-h-0 flex-1 flex-col gap-1 overflow-y-auto px-2 pb-2">
          {attacks.map((attack) => (
            <li
              key={attack.id}
              tabIndex={0}
              onMouseEnter={() => onHighlight(attack.id)}
              onMouseLeave={() => onHighlight(null)}
              onFocus={() => onHighlight(attack.id)}
              onBlur={() => onHighlight(null)}
              className={cn(
                "relative flex flex-col gap-2 rounded-control p-3 transition-colors duration-micro ease-out",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50",
                highlightedId === attack.id ? "bg-white/[0.06]" : "hover:bg-white/[0.03]",
              )}
            >
              {activeIds.includes(attack.id) ? (
                <span
                  aria-hidden="true"
                  className={cn(
                    "pointer-events-none absolute inset-0 animate-pulse-soft rounded-control motion-reduce:animate-none",
                    attack.severity === "critical"
                      ? "bg-severity-critical/[0.04]"
                      : "bg-severity-warning/[0.04]",
                  )}
                />
              ) : null}
              <div className="relative flex items-center justify-between gap-2">
                <SeverityBadge severity={attack.severity} />
                <time
                  dateTime={attack.at}
                  className="shrink-0 whitespace-nowrap font-mono text-caption text-fg-secondary"
                >
                  {formatTimestampUtc(attack.at)}
                </time>
              </div>
              <p className="relative flex items-center gap-2 font-mono text-body-sm text-fg">
                <span
                  aria-hidden="true"
                  className="rounded-[4px] bg-white/[0.06] px-1 py-0.5 text-caption text-fg-secondary"
                >
                  {attack.country.code}
                </span>
                <span className="sr-only">{attack.country.name}, </span>
                {attack.ip}
              </p>
              <p className="relative flex flex-wrap items-center gap-x-2 text-body-sm text-fg-secondary">
                <span className="font-medium text-fg">{attack.label}</span>
                <ArrowRight aria-label="vers" className="size-3.5 shrink-0" />
                <span className="font-mono">{attack.target.name}</span>
              </p>
            </li>
          ))}
        </ul>
      )}
    </aside>
  );
}
