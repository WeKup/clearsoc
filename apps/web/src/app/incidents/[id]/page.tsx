import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { IncidentDetail } from "@/components/incident/IncidentDetail";
import { INCIDENT_DETAILS } from "@/lib/demo/incident-4821";

export const dynamicParams = false;

export function generateStaticParams() {
  return Object.keys(INCIDENT_DETAILS).map((id) => ({ id }));
}

export function generateMetadata({ params }: { params: { id: string } }): Metadata {
  const data = INCIDENT_DETAILS[params.id];
  return { title: data ? `${data.incident.title} · ClearSOC` : "Incident · ClearSOC" };
}

export default function IncidentPage({ params }: { params: { id: string } }) {
  const data = INCIDENT_DETAILS[params.id];
  if (!data) notFound();
  return <IncidentDetail data={data} />;
}
