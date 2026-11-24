import type { Metadata } from "next";
import { IncidentsPage } from "@/components/incident/IncidentsPage";
import { incidents } from "@/lib/demo/dashboard";

export const metadata: Metadata = { title: "Incidents · ClearSOC" };

export default function Page() {
  return <IncidentsPage incidents={incidents} />;
}
