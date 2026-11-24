import type { Metadata } from "next";
import { SourcesPage } from "@/components/sources/SourcesPage";
import { getSources } from "@/lib/api/server-data";

export const metadata: Metadata = { title: "Sources · ClearSOC" };

export default async function Page() {
  const { sources, connectors, webhookBaseUrl } = await getSources();
  return (
    <SourcesPage initialSources={sources} connectors={connectors} webhookBaseUrl={webhookBaseUrl} />
  );
}
