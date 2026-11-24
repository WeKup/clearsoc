import type { Metadata } from "next";
import { IncidentsPage } from "@/components/incident/IncidentsPage";
import { getIncidents } from "@/lib/api/server-data";

export const metadata: Metadata = { title: "Incidents · ClearSOC" };

export default async function Page() {
  const { incidents, total, truncated } = await getIncidents();
  return <IncidentsPage incidents={incidents} total={total} truncated={truncated} />;
}
