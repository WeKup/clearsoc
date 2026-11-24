"use client";

import { motion } from "framer-motion";
import { Activity, Clock, Cloud, OctagonAlert } from "lucide-react";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import { MapPreview } from "@/components/molecules/MapPreview";
import { MetricCard } from "@/components/molecules/MetricCard";
import { NightSummary } from "@/components/molecules/NightSummary";
import { buildMetrics } from "@/lib/adapters";
import { api } from "@/lib/api/browser";
import { loadDashboard } from "@/lib/api/loaders";
import { anyEvent, useLive } from "@/lib/realtime/live";
import type { ApiMetrics, ApiNight } from "@/lib/types";
import type { Incident } from "@/lib/view-types";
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

/** Une icône par carte, dans l'ordre de `buildMetrics`. */
const METRIC_ICONS = [<Activity key="a" />, <Clock key="c" />, <Cloud key="s" />, <OctagonAlert key="o" />];

interface DashboardProps {
  night: ApiNight;
  metrics: ApiMetrics;
  incidents: Incident[];
  /** Heure du serveur : référence de « il y a … » (identique serveur et navigateur). */
  now: string;
}

export function Dashboard(initial: DashboardProps) {
  // Rechargé sur tout événement du flux (incident ou source) et sur `reset`.
  const { night, metrics, incidents, now } = useLive(initial, () => loadDashboard(api.get), anyEvent);
  const reduced = usePrefersReducedMotion();
  const section = reduced ? fadeSlideUpDelayedReduced : fadeSlideUpDelayed;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <h1 className="sr-only">Dashboard</h1>
      <motion.div {...section(0)}>
        <NightSummary
          period={night.period}
          critical={night.critical}
          warning={night.warning}
          safeSources={night.safeSources}
          href="/incidents"
        />
      </motion.div>

      {/* Bento : 2 colonnes sur mobile, 4 sur desktop. Les cards couvrent 3 rangées partagées
          (sous-grille) : le gap vertical passe par mb-4 sur chaque card, annulé en bas par -mb-4. */}
      <section aria-label="Indicateurs clés" className="-mb-4 grid grid-cols-2 gap-x-4 lg:grid-cols-4">
        {buildMetrics(metrics, now).map((metric, i) => (
          <MetricCard
            key={metric.label}
            className="mb-4"
            index={METRICS_START + i}
            label={metric.label}
            value={metric.value}
            unit={metric.unit}
            icon={METRIC_ICONS[i]}
            trend={metric.trend}
          />
        ))}
      </section>

      <motion.div {...section(MAP_ORDER)}>
        <MapPreview href="/map" />
      </motion.div>

      <section>
        <h2 className="sr-only">Incidents récents</h2>
        {incidents.length === 0 ? (
          <p className="py-8 text-center text-body-sm text-fg-secondary">
            Aucun incident pour l&apos;instant.
          </p>
        ) : (
          <IncidentFeed
            incidents={incidents}
            hrefBase="/incidents"
            label="Incidents récents"
            startIndex={FEED_START}
          />
        )}
      </section>
    </div>
  );
}
