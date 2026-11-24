import type { ApiService } from "./types";

/**
 * Table unique des services : nom, monogramme, teinte, disponibilité. Tout ce qui dépend
 * du service (logo, libellés, modale d'ajout) la lit ici ; ajouter un service = une entrée.
 */
export type Service = ApiService;

export interface ServiceConfig {
  name: string;
  /** Monogramme de la pastille (Geist Mono). */
  mark: string;
  /** Fond teinté + texte : la couleur de la marque, ou neutre quand il n'y en a pas. */
  tint: string;
  /** Sélectionnable à l'ajout d'une source. Sinon : affiché « Bientôt » et désactivé. */
  available: boolean;
}

export const SERVICES: Record<Service, ServiceConfig> = {
  aws: { name: "Amazon Web Services", mark: "AWS", tint: "bg-brand-aws/15 text-brand-aws", available: true },
  gcp: { name: "Google Cloud", mark: "GCP", tint: "bg-brand-gcp/15 text-brand-gcp", available: false },
  github: { name: "GitHub", mark: "GH", tint: "bg-brand-github/10 text-brand-github", available: true },
  webhook: { name: "Webhook", mark: "WH", tint: "bg-white/10 text-fg", available: true },
};

/** Ordre d'affichage dans la modale d'ajout. */
export const SERVICE_ORDER: readonly Service[] = ["aws", "gcp", "github", "webhook"];

/**
 * Régions AWS acceptées par l'API (liste fermée, `clearsoc_shared.regions.AWS_REGIONS` :
 * un test vérifie que les deux listes sont identiques).
 */
export const AWS_REGIONS: readonly string[] = [
  "af-south-1", "ap-east-1", "ap-east-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
  "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4",
  "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ca-central-1", "ca-west-1",
  "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2",
  "eu-west-1", "eu-west-2", "eu-west-3", "il-central-1", "me-central-1", "me-south-1",
  "mx-central-1", "sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2",
];
