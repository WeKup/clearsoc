import type { Metadata } from "next";
import { Dashboard } from "@/components/dashboard/Dashboard";
import { getDashboard } from "@/lib/api/server-data";

export const metadata: Metadata = { title: "Dashboard · ClearSOC" };

export default async function DashboardPage() {
  const { night, metrics, incidents, now } = await getDashboard();
  return <Dashboard night={night} metrics={metrics} incidents={incidents} now={now} />;
}
