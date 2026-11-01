import type { Incident } from "@/components/molecules/IncidentCard";

/* Données de démo : à remplacer par l'API. Cohérentes entre elles :
   7 incidents actifs = 2 critiques + 5 alertes ; dernier critique à 03:42 UTC,
   soit 4h 18min avant 08:00. */

export const NIGHT = {
  period: "23h → 8h",
  critical: 2,
  warning: 5,
  safeSources: 2,
} as const;

export const incidents: Incident[] = [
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
    id: "inc-4818",
    severity: "warning",
    title: "Bucket S3 accessible en lecture publique",
    detectedAt: "2026-11-01T00:47:30Z",
    source: { service: "aws", name: "prod-eu-west-3" },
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
    id: "inc-4813",
    severity: "warning",
    title: "Règle de pare-feu ouvrant le port 5432 à 0.0.0.0/0",
    detectedAt: "2026-10-31T23:21:12Z",
    source: { service: "gcp", name: "acme-analytics-prod" },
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
    id: "inc-4809",
    severity: "warning",
    title: "Secret détecté dans un workflow GitHub Actions",
    detectedAt: "2026-10-31T21:08:55Z",
    source: { service: "github", name: "acme-corp/infra" },
  },
  {
    id: "inc-4806",
    severity: "info",
    title: "Nouveau compte de service créé dans le projet GCP analytics",
    detectedAt: "2026-10-31T19:12:09Z",
    source: { service: "gcp", name: "acme-analytics-prod" },
  },
];
