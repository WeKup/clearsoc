"use client";

import { motion } from "framer-motion";
import { AiSummary } from "@/components/molecules/AiSummary";
import { Playbook } from "@/components/molecules/Playbook";
import { ReasoningCard } from "@/components/molecules/ReasoningCard";
import { Timeline } from "@/components/molecules/Timeline";
import type { IncidentDetailData } from "@/lib/demo/incidents";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { fadeSlideUpDelayed, fadeSlideUpDelayedReduced } from "@/utils/motion";
import { IncidentHeader } from "./IncidentHeader";

/**
 * Desktop : 2 colonnes (65 % / 35 %) — résumé + chronologie à gauche, raisonnement +
 * playbook à droite. Mobile : tout empilé dans le même ordre.
 * Apparition : header → résumé → (timeline en listItem) → colonne droite.
 */
export function IncidentDetail({ data }: { data: IncidentDetailData }) {
  const reduced = usePrefersReducedMotion();
  const section = reduced ? fadeSlideUpDelayedReduced : fadeSlideUpDelayed;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <motion.div {...section(0)}>
        <IncidentHeader incident={data.incident} />
      </motion.div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[65fr_35fr] lg:items-start lg:gap-x-8">
        <div className="flex min-w-0 flex-col gap-6">
          <motion.div {...section(1)}>
            <AiSummary summary={data.summary} severity={data.incident.severity} />
          </motion.div>
          <Timeline events={data.timeline} startIndex={3} />
        </div>

        <div className="flex min-w-0 flex-col gap-6">
          <motion.div {...section(2)}>
            <ReasoningCard reasons={data.reasoning} />
          </motion.div>
          <motion.div {...section(3)}>
            <Playbook steps={data.playbook} />
          </motion.div>
        </div>
      </div>
    </div>
  );
}
