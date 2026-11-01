"use client";

import { motion, useReducedMotion } from "framer-motion";
import { Activity, Clock, Cloud, OctagonAlert } from "lucide-react";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import { MapPreview } from "@/components/molecules/MapPreview";
import { MetricCard } from "@/components/molecules/MetricCard";
import { NightSummary } from "@/components/molecules/NightSummary";
import { incidents, NIGHT } from "@/lib/demo/dashboard";
import { fadeSlideUpDelayed, fadeSlideUpDelayedReduced } from "@/utils/motion";

/**
 * Ordre d'apparition : widget → métriques → feed → mini-map.
 * Le widget et la mini-map entrent en bloc (fadeSlideUp décalé) ; les métriques et le
 * feed entrent card par card via listItem (stagger 50 ms), avec un rang de départ qui
 * les place après le widget.
 */
const METRICS_START = 1;
const FEED_START = 4;
const MAP_ORDER = 5;

export function Dashboard() {
  const reduced = useReducedMotion();
  const section = reduced ? fadeSlideUpDelayedReduced : fadeSlideUpDelayed;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <motion.div {...section(0)}>
        <NightSummary {...NIGHT} href="/incidents" />
      </motion.div>

      {/* Bento : 2 colonnes sur mobile, 4 sur desktop, gap constant de 16px. */}
      <div className="grid grid-cols-2 items-start gap-4 lg:grid-cols-4">
        <h2 className="sr-only">Indicateurs clés</h2>
        <MetricCard
          index={METRICS_START}
          label="Incidents actifs"
          value={7}
          icon={<Activity />}
          trend={{ direction: "up", label: "3 de plus qu'hier", tone: "critical" }}
        />
        <MetricCard
          index={METRICS_START + 1}
          label="Temps de réponse moyen"
          value={14}
          unit="min"
          icon={<Clock />}
          trend={{ direction: "down", label: "22 % vs semaine", tone: "safe" }}
        />
        <MetricCard
          index={METRICS_START + 2}
          label="Sources connectées"
          value={2}
          unit="/ 3"
          icon={<Cloud />}
        />
        <MetricCard
          index={METRICS_START + 3}
          label="Dernier incident critique"
          value={4}
          unit="h"
          icon={<OctagonAlert />}
          trend={{ direction: "flat", label: "il y a 4h 18min" }}
        />

        <section className="col-span-2">
          <h2 className="sr-only">Incidents récents</h2>
          <IncidentFeed
            incidents={incidents}
            hrefBase="/incidents"
            label="Incidents récents"
            startIndex={FEED_START}
          />
        </section>

        <motion.div {...section(MAP_ORDER)} className="col-span-2">
          <MapPreview href="/map" />
        </motion.div>
      </div>
    </div>
  );
}
