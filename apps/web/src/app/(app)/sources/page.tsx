import type { Metadata } from "next";
import { SourcesPage } from "@/components/sources/SourcesPage";
import { sources } from "@/lib/demo/sources";

export const metadata: Metadata = { title: "Sources · ClearSOC" };

export default function Page() {
  return <SourcesPage initialSources={sources} />;
}
