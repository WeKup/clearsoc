import { SourcesPage } from "@/components/sources/SourcesPage";
import { sources } from "@/lib/demo/sources";

export default function Page() {
  return <SourcesPage initialSources={sources} />;
}
