import { toAttack, toDetail, toIncident, toSource } from "@/lib/adapters";
import type { Attack } from "@/lib/attack-types";
import type {
  ApiAttacks,
  ApiDashboard,
  ApiIncidentDetail,
  ApiIncidentPage,
  ApiMetrics,
  ApiNight,
  ApiPlaybookProgress,
  ApiSourceList,
} from "@/lib/types";
import type { Incident, IncidentDetailData, Source } from "@/lib/view-types";

/**
 * Lectures partagées : le rendu serveur (`serverGet`) et le rechargement ciblé du navigateur
 * (`api.get`, sur un événement du flux) passent par les MÊMES fonctions. Chacune reçoit son
 * `get` et rend des types de vue.
 */
export type Get = <T>(path: string) => Promise<T>;

const isoNow = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");

/** Plafond de la liste des incidents : 5 pages de 100. Au-delà, l'écran le dit. */
const MAX_PAGES = 5;

export interface DashboardData {
  night: ApiNight;
  metrics: ApiMetrics;
  incidents: Incident[];
  /** Heure de la lecture : référence des durées « il y a … ». */
  now: string;
}

export async function loadDashboard(get: Get): Promise<DashboardData> {
  const [dashboard, recent] = await Promise.all([
    get<ApiDashboard>("/dashboard"),
    get<ApiIncidentPage>("/incidents?sort=-detectedAt&limit=10"),
  ]);
  return {
    night: dashboard.night,
    metrics: dashboard.metrics,
    incidents: recent.items.map(toIncident),
    now: isoNow(),
  };
}

export interface IncidentListData {
  incidents: Incident[];
  total: number;
  truncated: boolean;
}

export async function loadIncidents(get: Get): Promise<IncidentListData> {
  const incidents: Incident[] = [];
  let cursor: string | null = null;
  let total = 0;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const query: string = `/incidents?sort=-detectedAt&limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`;
    const result: ApiIncidentPage = await get<ApiIncidentPage>(query);
    incidents.push(...result.items.map(toIncident));
    total = result.total;
    cursor = result.nextCursor;
    if (!cursor) break;
  }
  return { incidents, total, truncated: cursor !== null };
}

export interface IncidentData {
  data: IncidentDetailData;
  done: string[];
}

export async function loadIncident(get: Get, id: string): Promise<IncidentData> {
  const [detail, progress] = await Promise.all([
    get<ApiIncidentDetail>(`/incidents/${id}`),
    get<ApiPlaybookProgress>(`/incidents/${id}/playbook-progress`),
  ]);
  return { data: toDetail(detail), done: progress.done };
}

export async function loadSources(get: Get): Promise<Source[]> {
  return (await get<ApiSourceList>("/sources")).items.map(toSource);
}

export interface AttacksData {
  attacks: Attack[];
  now: string;
}

export async function loadAttacks(get: Get): Promise<AttacksData> {
  // L'écran filtre 24 h / 7 j / 30 j : on lit la fenêtre la plus large.
  const result = await get<ApiAttacks>("/attacks?period=30d");
  return { attacks: result.items.map(toAttack), now: result.now };
}
