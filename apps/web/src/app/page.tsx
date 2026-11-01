import { Activity, Plus, Trash2 } from "lucide-react";
import { Badge } from "@/components/atoms/Badge";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { StatusDot } from "@/components/atoms/StatusDot";
import { Textarea } from "@/components/atoms/Textarea";
import { Tooltip } from "@/components/atoms/Tooltip";
import type { Incident } from "@/components/molecules/IncidentCard";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import { MetricCard } from "@/components/molecules/MetricCard";
import { SeverityBadge } from "@/components/molecules/SeverityBadge";
import { SourceCard, type Source } from "@/components/molecules/SourceCard";

/* Page de démo Phase 1 : sert uniquement à valider les composants. */

const incidentData: Incident[] = [
  {
    id: "inc-4821",
    severity: "critical",
    title: "Clé d'accès AWS exposée dans un commit public",
    detectedAt: "2026-11-01T03:42:17Z",
    source: { service: "github", name: "acme-corp/api-gateway" },
    ip: "185.220.101.34",
  },
  {
    id: "inc-4819",
    severity: "critical",
    title: "Exécution de code à distance sur le bastion SSH (regreSSHion)",
    detectedAt: "2026-11-01T01:15:52Z",
    source: { service: "aws", name: "prod-eu-west-3" },
    cve: "CVE-2024-6387",
    ip: "45.155.205.233",
  },
  {
    id: "inc-4815",
    severity: "warning",
    title: "Pic de tentatives de connexion échouées sur la console IAM",
    detectedAt: "2026-10-31T23:58:04Z",
    source: { service: "aws", name: "prod-eu-west-3" },
    ip: "103.152.220.44",
  },
  {
    id: "inc-4811",
    severity: "warning",
    title: "Dépendance vulnérable détectée dans le service de rendu d'images",
    detectedAt: "2026-10-31T22:30:41Z",
    source: { service: "github", name: "acme-corp/web-app" },
    cve: "CVE-2023-4863",
  },
  {
    id: "inc-4806",
    severity: "info",
    title: "Nouveau compte de service créé dans le projet GCP analytics",
    detectedAt: "2026-10-31T19:12:09Z",
    source: { service: "gcp", name: "acme-analytics-prod" },
  },
];


const sources: Source[] = [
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

export default function Page() {
  return (
    <main className="mx-auto flex max-w-5xl flex-col gap-12 px-4 py-12 sm:px-6">
      <header className="flex flex-col gap-2">
        <h1 className="text-heading font-semibold">Phase 1 : design system</h1>
        <p className="text-subtitle text-fg-secondary">
          Atoms et molecules ClearSOC. Page de contrôle visuel, à supprimer avant la Phase 2.
        </p>
      </header>

      <section aria-labelledby="atoms" className="flex flex-col gap-6">
        <h2 id="atoms" className="sr-only">Atoms</h2>

        <div className="flex flex-wrap items-center gap-3">
          <Button icon={<Plus />}>Ajouter une source</Button>
          <Button variant="secondary">Annuler</Button>
          <Button variant="danger" icon={<Trash2 />}>Déconnecter</Button>
          <Button loading>Synchronisation</Button>
          <Button disabled>Indisponible</Button>
          <Tooltip content="Voir l'activité des dernières 24 h">
            <Button variant="secondary" size="sm" aria-label="Activité">
              <Activity aria-hidden="true" className="size-4" />
            </Button>
          </Tooltip>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity="critical" />
          <SeverityBadge severity="warning" />
          <SeverityBadge severity="safe" />
          <SeverityBadge severity="info" />
          <Badge>Neutre</Badge>
        </div>

        <div className="flex flex-wrap items-center gap-6">
          <StatusDot status="online" showLabel />
          <StatusDot status="offline" showLabel />
          <StatusDot status="syncing" showLabel />
          <StatusDot status="error" showLabel />
        </div>

        <div className="grid gap-6 sm:grid-cols-2">
          <Input
            label="Clé d'accès (lecture seule)"
            hint="Nous ne demandons jamais de droits d'écriture."
            placeholder="AKIAIOSFODNN7EXAMPLE"
            mono
          />
          <Input
            label="Région"
            defaultValue="eu-west-33"
            error="Cette région n'existe pas. Essayez eu-west-3."
          />
          <div className="sm:col-span-2">
            <Textarea
              label="Notes de réponse"
              placeholder="aws iam list-access-keys --user-name deploy-bot"
              mono
            />
          </div>
        </div>
      </section>

      <section aria-labelledby="metrics" className="flex flex-col gap-6">
        <h2 id="metrics" className="sr-only">Métriques</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <MetricCard
            index={0}
            label="Incidents actifs"
            value={7}
            trend={{ direction: "up", label: "3 de plus qu'hier" }}
          />
          <MetricCard
            index={1}
            label="Temps de réponse moyen"
            value={14}
            unit="min"
            trend={{ direction: "down", label: "22 % vs la semaine passée" }}
          />
          <MetricCard index={2} label="Sources connectées" value={2} unit="/ 3" />
          <MetricCard
            index={3}
            label="Dernier incident critique"
            value="4 h"
            trend={{ direction: "flat", label: "Il y a 4 h 18 min" }}
          />
        </div>
      </section>

      <section aria-labelledby="sources" className="flex flex-col gap-6">
        <h2 id="sources" className="sr-only">Sources</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {sources.map((s, i) => (
            <SourceCard key={s.id} source={s} index={i} href={`/sources/${s.id}`} />
          ))}
        </div>
      </section>

      <section aria-labelledby="feed" className="flex flex-col gap-6">
        <h2 id="feed" className="sr-only">Feed d'incidents</h2>
        <IncidentFeed
          incidents={incidentData}
          hrefBase="/incidents"
          label="Incidents récents"
        />
      </section>
    </main>
  );
}
