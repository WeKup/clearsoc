import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { IncidentDetail } from "@/components/incident/IncidentDetail";
import { INCIDENT_DETAILS } from "@/lib/demo/incidents";

export const dynamicParams = false;

interface IncidentPageProps {
  // Next 15+ : les params de route sont asynchrones.
  params: Promise<{ id: string }>;
}

export function generateStaticParams() {
  return Object.keys(INCIDENT_DETAILS).map((id) => ({ id }));
}

export async function generateMetadata({ params }: IncidentPageProps): Promise<Metadata> {
  const { id } = await params;
  const data = INCIDENT_DETAILS[id];
  return { title: data ? `${data.incident.title} · ClearSOC` : "Incident · ClearSOC" };
}

export default async function IncidentPage({ params }: IncidentPageProps) {
  const { id } = await params;
  const data = INCIDENT_DETAILS[id];
  if (!data) notFound();
  // key : le statut et les étapes cochées ne doivent pas passer d'un incident à l'autre.
  return <IncidentDetail key={data.incident.id} data={data} />;
}
