import type { Source } from "@/components/molecules/SourceCard";

/* Données de démo : à remplacer par l'API. */
export const sources: Source[] = [
  {
    id: "src-aws",
    service: "aws",
    name: "Production",
    account: "412958307716 · eu-west-3",
    status: "online",
    lastSyncAt: "2026-11-01T08:00:12Z",
  },
  {
    id: "src-gcp",
    service: "gcp",
    name: "Analytics",
    account: "acme-analytics-prod",
    status: "syncing",
    lastSyncAt: "2026-11-01T07:58:40Z",
  },
  {
    id: "src-gh",
    service: "github",
    name: "Organisation acme-corp",
    account: "acme-corp",
    status: "error",
    lastSyncAt: "2026-10-31T21:04:55Z",
    error: "Jeton GitHub expiré. Générez un nouveau jeton et reconnectez la source.",
  },
];
