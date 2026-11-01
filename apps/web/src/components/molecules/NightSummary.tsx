"use client";

import Link from "next/link";
import { motion, useReducedMotion } from "framer-motion";
import { ChevronRight, Check } from "lucide-react";
import { useEntrance } from "@/components/EntranceProvider";
import { Badge } from "@/components/atoms/Badge";
import { cn } from "@/lib/cn";
import {
  scaleIn,
  scaleInReduced,
  staggerContainerAt,
  staggerItem,
  staggerItemReduced,
} from "@/utils/motion";

interface NightSummaryProps {
  /** Ex. "23h → 8h" */
  period: string;
  critical: number;
  warning: number;
  /** Nombre de sources sans anomalie. */
  safeSources: number;
  /** Destination des lignes cliquables. */
  href: string;
}

const plural = (n: number, one: string, many: string) => (n > 1 ? many : one);

const ROW =
  "flex w-full items-center gap-3 rounded-control px-3 py-2.5 text-body-sm font-medium";

/**
 * "Pendant que tu dormais" : premier élément vu chaque matin.
 * Trois lignes (une par sévérité), la critique en premier ; s'il n'y a ni critique
 * ni alerte, une seule ligne "Nuit calme".
 */
export function NightSummary({ period, critical, warning, safeSources, href }: NightSummaryProps) {
  const reduced = useReducedMotion();
  const entrance = useEntrance();
  const item = reduced ? staggerItemReduced : staggerItem;
  const calm = critical === 0 && warning === 0;

  return (
    <section aria-labelledby="night-summary-title" className="rounded-card bg-bg-elevated p-5">
      <header className="flex items-baseline justify-between gap-4">
        <h2 id="night-summary-title" className="text-subtitle font-semibold text-fg">
          <span aria-hidden="true" className="mr-2">
            🌙
          </span>
          Pendant que tu dormais
        </h2>
        <span className="font-mono text-caption text-fg-secondary">{period}</span>
      </header>

      {calm ? (
        <motion.p
          {...(entrance ? (reduced ? scaleInReduced : scaleIn) : { initial: false as const })}
          className={cn(ROW, "mt-4 bg-severity-safe/[0.08] text-severity-safe")}
        >
          Nuit calme
          <Check aria-hidden="true" className="size-4" />
        </motion.p>
      ) : (
        // 80 ms entre les lignes ; la ligne critique, en premier dans le DOM, apparaît en premier.
        <motion.ul
          {...staggerContainerAt(0.08, 0.1)}
          initial={entrance ? "hidden" : false}
          className="mt-4 flex flex-col gap-2">
          {critical > 0 ? (
            <motion.li variants={item.variants}>
              <Link
                href={href}
                className={cn(
                  ROW,
                  "bg-severity-critical/[0.08] text-severity-critical no-underline transition-colors duration-micro ease-out hover:bg-severity-critical/[0.12] hover:no-underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50",
                )}
              >
                <Badge variant="critical" aria-hidden="true" className="tabular-nums">
                  {critical}
                </Badge>
                <span className="flex-1">
                  {critical} {plural(critical, "incident critique", "incidents critiques")}
                </span>
                <ChevronRight aria-hidden="true" className="size-4" />
              </Link>
            </motion.li>
          ) : null}

          {warning > 0 ? (
            <motion.li variants={item.variants}>
              <Link
                href={href}
                className={cn(
                  ROW,
                  "bg-severity-warning/[0.08] text-severity-warning no-underline transition-colors duration-micro ease-out hover:bg-severity-warning/[0.12] hover:no-underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50",
                )}
              >
                <Badge variant="warning" aria-hidden="true" className="tabular-nums">
                  {warning}
                </Badge>
                <span className="flex-1">
                  {warning} {plural(warning, "alerte à checker", "alertes à checker")}
                </span>
                <ChevronRight aria-hidden="true" className="size-4" />
              </Link>
            </motion.li>
          ) : null}

          {/* Information, pas une action : non cliquable, donc sans chevron. */}
          <motion.li variants={item.variants}>
            <div className={cn(ROW, "bg-severity-safe/[0.08] text-severity-safe")}>
              <Badge variant="safe" aria-hidden="true" className="tabular-nums">
                {safeSources}
              </Badge>
              <span className="flex-1">
                RAS sur {safeSources} {plural(safeSources, "source", "sources")}
              </span>
            </div>
          </motion.li>
        </motion.ul>
      )}
    </section>
  );
}
