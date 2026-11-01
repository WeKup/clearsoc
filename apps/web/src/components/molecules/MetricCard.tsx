"use client";

import type { ReactNode } from "react";
import { motion } from "framer-motion";
import { ArrowDownRight, ArrowRight, ArrowUpRight } from "lucide-react";
import { cn } from "@/lib/cn";
import { sparklinePath } from "@/lib/sparkline";
import { useEntrance } from "@/components/EntranceProvider";
import { listItem } from "@/utils/motion";

type Direction = "up" | "down" | "flat";

export interface MetricTrend {
  direction: Direction;
  /** Ex. "12 % vs hier" */
  label: string;
  /**
   * Couleur sémantique de la tendance, réservée aux sévérités :
   * "critical" quand ça empire, "safe" quand ça s'améliore. Neutre par défaut.
   */
  tone?: "critical" | "safe";
}

interface MetricCardProps {
  label: string;
  /**
   * Les valeurs se remplacent sans animation de comptage :
   * un chiffre qui change doit être lu, pas regardé.
   */
  value: string | number;
  /** Ex. "min", "/ 4" */
  unit?: string;
  trend?: MetricTrend;
  icon?: ReactNode;
  /** Rang dans la grille : pilote le délai d'entrée (listItem). */
  index?: number;
  className?: string;
}

const TREND_ICON = {
  up: ArrowUpRight,
  down: ArrowDownRight,
  flat: ArrowRight,
} as const;

const DIRECTION_SR: Record<Direction, string> = {
  up: "En hausse",
  down: "En baisse",
  flat: "Stable",
};

export function MetricCard({
  label,
  value,
  unit,
  trend,
  icon,
  index = 0,
  className,
}: MetricCardProps) {
  const entrance = useEntrance();
  const TrendIcon = trend ? TREND_ICON[trend.direction] : null;

  return (
    <motion.div
      {...(entrance ? listItem(index) : { initial: false as const })}
      className={cn(
        // Sous-grille : la card couvre 3 rangées du parent (label / chiffre / tendance), partagées
        // avec ses voisines, donc mêmes hauteurs et mêmes lignes de base.
        "relative row-span-3 grid grid-rows-subgrid overflow-hidden rounded-card border border-line bg-bg-elevated p-5",
        className,
      )}
    >
      {/* Sparkline purement décorative : aucune donnée réelle, ignorée des lecteurs d'écran. */}
      <svg
        aria-hidden="true"
        focusable="false"
        viewBox="0 0 100 40"
        preserveAspectRatio="none"
        className="pointer-events-none absolute inset-x-0 bottom-0 h-16 w-full"
      >
        <path
          d={sparklinePath(label)}
          fill="none"
          stroke="rgba(255, 255, 255, 0.08)"
          strokeWidth={1.5}
          strokeLinecap="round"
          vectorEffect="non-scaling-stroke"
        />
      </svg>

      <dl className="relative row-span-3 grid grid-rows-subgrid gap-y-0 [&>dt]:mb-6">
        <dt className="flex items-center justify-between gap-2 text-body-sm font-medium text-fg-secondary">
          {label}
          {icon ? (
            <span aria-hidden="true" className="text-fg-muted [&>svg]:size-4">
              {icon}
            </span>
          ) : null}
        </dt>

        <dd className="flex items-baseline gap-2">
          <span className="text-4xl font-semibold tracking-tight tabular-nums text-fg">
            {value}
          </span>
          {unit ? <span className="text-subtitle text-fg-secondary">{unit}</span> : null}
        </dd>

        {trend && TrendIcon ? (
          <dd
            className={cn(
              "mt-2 inline-flex items-center gap-1 text-body-sm",
              trend.tone === "critical" && "text-severity-critical",
              trend.tone === "safe" && "text-severity-safe",
              !trend.tone && "text-fg-secondary",
            )}
          >
            <TrendIcon aria-hidden="true" className="size-4" />
            <span className="sr-only">{DIRECTION_SR[trend.direction]} : </span>
            {trend.label}
          </dd>
        ) : null}
      </dl>
    </motion.div>
  );
}
