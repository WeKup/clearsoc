import type { MetricTrend } from "@/components/molecules/MetricCard";
import type { Attack } from "./attack-types";
import type {
  ApiAttack,
  ApiIncident,
  ApiIncidentDetail,
  ApiMetrics,
  ApiSource,
  ApiTimelineEvent,
} from "./types";
import type { Incident, IncidentDetailData, Source, TimelineEvent } from "./view-types";

/**
 * Couche d'adaptation entre le contrat de l'API (`Api*`) et les composants. Aucun composant
 * ne connaît le contrat ; une évolution de l'un ne touche que ce fichier.
 */

export function toIncident(api: ApiIncident): Incident {
  const incident: Incident = {
    id: api.id,
    severity: api.severity,
    title: api.title,
    detectedAt: api.detectedAt,
    source: { service: api.source.service, name: api.source.name },
  };
  if (api.cve) incident.cve = api.cve;
  if (api.ip) incident.ip = api.ip;
  return incident;
}

function toTimelineEvent(api: ApiTimelineEvent): TimelineEvent {
  const event: TimelineEvent = {
    id: api.id,
    at: api.at,
    title: api.title,
    source: { service: api.source.service, name: api.source.name },
  };
  if (api.trigger) event.trigger = true;
  return event;
}

/** D-8 : l'API est plate, les composants attendent `{incident, …}`. */
export function toDetail(api: ApiIncidentDetail): IncidentDetailData {
  return {
    incident: toIncident(api),
    status: api.status,
    textSource: api.textSource,
    summary: {
      happened: api.summary.happened,
      impact: api.summary.impact,
      exposed: { heading: api.summary.exposed.heading, lines: [...api.summary.exposed.lines] },
    },
    timeline: api.timeline.map(toTimelineEvent),
    reasoning: [...api.reasoning],
    playbook: api.playbook.map((s) => ({ id: s.id, title: s.title, description: s.description })),
  };
}

export function toSource(api: ApiSource): Source {
  const source: Source = {
    id: api.id,
    service: api.service,
    name: api.name,
    account: api.account,
    status: api.status,
    lastSyncAt: api.lastSyncAt,
  };
  if (api.error) source.error = api.error;
  if (api.notice) source.notice = api.notice;
  if (api.demo) source.demo = true;
  return source;
}

export function toAttack(api: ApiAttack): Attack {
  return {
    id: api.id,
    ip: api.ip,
    country: { name: api.country.name, code: api.country.code },
    origin: [api.origin[0], api.origin[1]],
    target: {
      name: api.target.name,
      coords: api.target.coords ? [api.target.coords[0], api.target.coords[1]] : null,
    },
    type: api.type,
    label: api.label,
    severity: api.severity,
    at: api.at,
  };
}

// --- Métriques (D-7 : l'API renvoie des nombres, la mise en forme est ici) ------------------

export interface MetricProps {
  label: string;
  value: string | number;
  unit?: string;
  trend?: MetricTrend;
}

const NO_DATA = "—";

function activeIncidents(m: ApiMetrics["activeIncidents"]): MetricProps {
  const { value, deltaVsYesterday: d } = m;
  const trend: MetricTrend =
    d > 0
      ? { direction: "up", label: `${d} de plus qu'hier`, tone: "critical" }
      : d < 0
        ? { direction: "down", label: `${-d} de moins qu'hier`, tone: "safe" }
        : { direction: "flat", label: "Autant qu'hier" };
  return { label: "Incidents actifs", value, trend };
}

function responseTime(m: ApiMetrics["avgResponseMinutes"]): MetricProps {
  const label = "Temps de réponse moyen";
  if (m.value === null) return { label, value: NO_DATA };
  const props: MetricProps = { label, value: Math.round(m.value), unit: "min" };
  if (m.deltaPctVsWeek !== null) {
    const pct = Math.round(m.deltaPctVsWeek);
    props.trend =
      pct < 0
        ? { direction: "down", label: `${-pct} % vs semaine`, tone: "safe" }
        : pct > 0
          ? { direction: "up", label: `${pct} % vs semaine`, tone: "critical" }
          : { direction: "flat", label: "Stable vs semaine" };
  }
  return props;
}

function lastCritical(m: ApiMetrics["lastCritical"], nowIso: string): MetricProps {
  const label = "Dernier incident critique";
  if (m.at === null) {
    return { label, value: NO_DATA, trend: { direction: "flat", label: "Aucun pour l'instant" } };
  }
  const minutes = Math.max(0, Math.round((Date.parse(nowIso) - Date.parse(m.at)) / 60_000));
  if (minutes < 60) {
    return { label, value: minutes, unit: "min", trend: { direction: "flat", label: `il y a ${minutes}min` } };
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    const rest = minutes % 60;
    return {
      label,
      value: hours,
      unit: "h",
      trend: { direction: "flat", label: `il y a ${hours}h ${rest}min` },
    };
  }
  const days = Math.floor(hours / 24);
  return { label, value: days, unit: "j", trend: { direction: "flat", label: `il y a ${days} j` } };
}

/**
 * Les quatre cartes du dashboard. `nowIso` est fourni par l'appelant (heure du serveur au
 * rendu) : jamais `Date.now()` ici, pour que serveur et navigateur affichent la même chose.
 */
export function buildMetrics(metrics: ApiMetrics, nowIso: string): MetricProps[] {
  return [
    activeIncidents(metrics.activeIncidents),
    responseTime(metrics.avgResponseMinutes),
    {
      label: "Sources connectées",
      value: metrics.sources.connected,
      unit: `/ ${metrics.sources.total}`,
    },
    lastCritical(metrics.lastCritical, nowIso),
  ];
}
