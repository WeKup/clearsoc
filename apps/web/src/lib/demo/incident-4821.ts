import type { Incident } from "@/components/molecules/IncidentCard";
import type { Service } from "@/components/atoms/ServiceLogo";

export interface TimelineEvent {
  id: string;
  /** ISO 8601 */
  at: string;
  title: string;
  source: { service: Service; name: string };
  /** Le déclencheur de l'incident : dot plus gros et coloré. */
  trigger?: boolean;
}

export interface PlaybookStep {
  id: string;
  title: string;
  description: string;
}

export interface AiSummaryData {
  /** 1-2 phrases. */
  happened: string;
  /** Une ligne. */
  impact: string;
  exposed: { bucket: string; objects: number; window: string };
}

export interface IncidentDetailData {
  incident: Incident;
  summary: AiSummaryData;
  timeline: TimelineEvent[];
  reasoning: string[];
  playbook: PlaybookStep[];
}

/* Démo : incident inc-4821. Cohérent avec le feed du dashboard
   (détecté à 03:42:17 UTC, source GitHub acme-corp/api-gateway, IP 185.220.101.34). */
export const INCIDENT_4821: IncidentDetailData = {
  incident: {
    id: "inc-4821",
    severity: "critical",
    title: "Clé d'accès AWS exposée dans un commit public",
    detectedAt: "2026-11-01T03:42:17Z",
    source: { service: "github", name: "acme-corp/api-gateway" },
    ip: "185.220.101.34",
  },

  summary: {
    happened:
      "Une clé d'accès AWS de l'utilisateur IAM deploy-bot a été poussée dans un commit public de acme-corp/api-gateway à 03:41 UTC. Six minutes plus tard, elle a été utilisée depuis 185.220.101.34, un nœud de sortie Tor.",
    impact:
      "Accès en lecture et écriture à la production : traitez les données du bucket comme exfiltrées.",
    exposed: { bucket: "s3://acme-prod-uploads", objects: 214, window: "3 min" },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-11-01T03:41:05Z",
      title: "Commit a3f9c1e poussé sur main avec un fichier .env contenant la clé",
      source: { service: "github", name: "acme-corp/api-gateway" },
      trigger: true,
    },
    {
      id: "ev-2",
      at: "2026-11-01T03:42:17Z",
      title: "Le secret scanning détecte une clé d'accès AWS dans le commit",
      source: { service: "github", name: "acme-corp/api-gateway" },
    },
    {
      id: "ev-3",
      at: "2026-11-01T03:42:41Z",
      title: "Clé rattachée à deploy-bot : accès S3 lecture/écriture sur acme-prod-uploads",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-4",
      at: "2026-11-01T03:47:52Z",
      title: "Premier appel ListBuckets depuis 185.220.101.34, hors des IP du CI",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-5",
      at: "2026-11-01T03:49:10Z",
      title: "214 objets lus par GetObject dans acme-prod-uploads en 3 minutes",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
  ],

  reasoning: [
    "La clé est valide : elle correspond à un utilisateur IAM actif (deploy-bot). Une clé révoquée aurait été classée « Attention », pas « Critique ».",
    "Le dépôt est public : les scanners automatiques indexent les nouveaux commits en quelques minutes, et le premier accès est survenu 6 minutes après le push.",
    "L'origine est inhabituelle : 185.220.101.34 est un nœud de sortie Tor, alors que deploy-bot n'appelle l'API que depuis les IP de GitHub Actions depuis 90 jours.",
    "Le comportement ressemble à une collecte automatisée : un ListBuckets suivi d'une rafale de GetObject sur un bucket de production, ce qu'un déploiement ne fait jamais.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Révoquer la clé d'accès",
      description:
        "Désactivez AKIAIOSFODNN7EXAMPLE dans IAM, puis créez une nouvelle clé et stockez-la dans GitHub Secrets.",
    },
    {
      id: "step-2",
      title: "Analyser les logs CloudTrail",
      description:
        "Listez tous les appels de deploy-bot depuis 03:41 UTC, en priorité ceux venant de 185.220.101.34.",
    },
    {
      id: "step-3",
      title: "Vérifier les accès au bucket",
      description:
        "Contrôlez les 214 objets lus dans acme-prod-uploads et identifiez les données personnelles concernées.",
    },
    {
      id: "step-4",
      title: "Notifier l'équipe",
      description:
        "Prévenez l'équipe plateforme et le DPO sur #sec-alerts. Une notification à la CNIL peut être requise sous 72 h.",
    },
    {
      id: "step-5",
      title: "Rédiger le post-mortem",
      description:
        "Purgez le secret de l'historique Git, activez la push protection GitHub et documentez la cause racine.",
    },
  ],
};

export const INCIDENT_DETAILS: Record<string, IncidentDetailData> = {
  [INCIDENT_4821.incident.id]: INCIDENT_4821,
};
