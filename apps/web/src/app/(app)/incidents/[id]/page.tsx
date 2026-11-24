import type { Metadata } from "next";
import { IncidentDetail } from "@/components/incident/IncidentDetail";
import { getIncident } from "@/lib/api/server-data";

interface IncidentPageProps {
  // Next 15+ : les params de route sont asynchrones.
  params: Promise<{ id: string }>;
}

export async function generateMetadata({ params }: IncidentPageProps): Promise<Metadata> {
  const { id } = await params;
  const { data } = await getIncident(id);
  return { title: `${data.incident.title} · ClearSOC` };
}

export default async function IncidentPage({ params }: IncidentPageProps) {
  const { id } = await params;
  const { data, done } = await getIncident(id);
  // key : le statut et les étapes cochées ne doivent pas passer d'un incident à l'autre.
  return <IncidentDetail key={data.incident.id} data={data} initialDone={done} />;
}
