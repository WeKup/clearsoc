"use client";

import { motion } from "framer-motion";
import { Activity, Clock, Cloud, OctagonAlert } from "lucide-react";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import { MapPreview } from "@/components/molecules/MapPreview";
import { MetricCard } from "@/components/molecules/MetricCard";
import { NightSummary } from "@/components/molecules/NightSummary";
import { incidents, NIGHT } from "@/lib/demo/dashboard";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { fadeSlideUpDelayed, fadeSlideUpDelayedReduced } from "@/utils/motion";

/**
 * Ordre à l'écran : widget → métriques → mini-map → feed. Ordre d'apparition : widget → métriques → mini-map → feed.
 * Le widget et la mini-map entrent en bloc (fadeSlideUp décalé) ; les métriques et le
 * feed entrent card par card via listItem (stagger 50 ms), avec un rang de départ qui
 * les place après le widget.
 */
const METRICS_START = 1;
const MAP_ORDER = 4;
const FEED_START = 6;

export function Dashboard() {
  const reduced = usePrefersReducedMotion();
  const section = reduced ? fadeSlideUpDelayedReduced : fadeSlideUpDelayed;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <h1 className="sr-only">Dashboard</h1>
      <motion.div {...section(0)}>
        <NightSummary {...NIGHT} href="/incidents" />
      </motion.div>

      {/* Bento : 2 colonnes sur mobile, 4 sur desktop. Les cards couvrent 3 rangées partagées
          (sous-grille) : le gap vertical passe par mb-4 sur chaque card, annulé en bas par -mb-4. */}
      <section aria-label="Indicateurs clés" className="-mb-4 grid grid-cols-2 gap-x-4 lg:grid-cols-4">
        <MetricCard
          className="mb-4"
          index={METRICS_START}
          label="Incidents actifs"
          value={7}
          icon={<Activity />}
          trend={{ direction: "up", label: "3 de plus qu'hier", tone: "critical" }}
        />
        <MetricCard
          className="mb-4"
          index={METRICS_START + 1}
          label="Temps de réponse moyen"
          value={14}
          unit="min"
          icon={<Clock />}
          trend={{ direction: "down", label: "22 % vs semaine", tone: "safe" }}
        />
        <MetricCard
          className="mb-4"
          index={METRICS_START + 2}
          label="Sources connectées"
          value={2}
          unit="/ 3"
          icon={<Cloud />}
        />
        <MetricCard
          className="mb-4"
          index={METRICS_START + 3}
          label="Dernier incident critique"
          value={4}
          unit="h"
          icon={<OctagonAlert />}
          trend={{ direction: "flat", label: "il y a 4h 18min" }}
        />
      </section>

      <motion.div {...section(MAP_ORDER)}>
        <MapPreview href="/map" />
      </motion.div>

      <section>
        <h2 className="sr-only">Incidents récents</h2>
        <IncidentFeed
          incidents={incidents}
          hrefBase="/incidents"
          label="Incidents récents"
          startIndex={FEED_START}
        />
      </section>
    </div>
  );
}
