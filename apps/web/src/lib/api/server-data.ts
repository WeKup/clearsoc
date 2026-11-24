import { cache } from "react";
import { notFound } from "next/navigation";
import type {
  ApiConnectorList,
  ApiMe,
  ApiMemberList,
  ApiNotificationPreferences,
} from "@/lib/types";
import type { Source } from "@/lib/view-types";
import {
  loadAttacks,
  loadDashboard,
  loadIncident,
  loadIncidents,
  loadSources,
  type IncidentData,
} from "./loaders";
import { serverGet } from "./server";
import { webhookBaseUrl } from "./webhook-url";

/**
 * Lectures des écrans serveur : API → adaptateurs → types de vue (les chargeurs sont ceux
 * que le navigateur réutilise pour recharger sur un événement du flux). Un composant ne voit
 * jamais un type `Api*`.
 */

const INCIDENT_ID = /^inc-[1-9][0-9]{3,8}$/;

export const getMe = cache(() => serverGet<ApiMe>("/me"));

export const getDashboard = () => loadDashboard(serverGet);

export const getIncidents = () => loadIncidents(serverGet);

/** Un incident, lu une seule fois par rendu (métadonnées et page partagent l'appel). */
export const getIncident = cache(async (id: string): Promise<IncidentData> => {
  if (!INCIDENT_ID.test(id)) notFound();
  return loadIncident(serverGet, id);
});

export async function getSources(): Promise<{
  sources: Source[];
  connectors: ApiConnectorList["items"];
  webhookBaseUrl: string;
}> {
  const [sources, connectors] = await Promise.all([
    loadSources(serverGet),
    serverGet<ApiConnectorList>("/connectors"),
  ]);
  return { sources, connectors: connectors.items, webhookBaseUrl: webhookBaseUrl() };
}

export const getAttacks = () => loadAttacks(serverGet);

export async function getSettings() {
  const [me, preferences, team] = await Promise.all([
    getMe(),
    serverGet<ApiNotificationPreferences>("/me/notification-preferences"),
    serverGet<ApiMemberList>("/team"),
  ]);
  return { me, preferences, members: team.items };
}
