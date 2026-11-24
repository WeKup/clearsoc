import type { Severity } from "./severity";
import type { Service } from "./services";

/**
 * Types des composants (vue). Les types `Api*` de `types.ts` sont le contrat de l'API ;
 * `adapters.ts` convertit de l'un à l'autre. Ces types étaient exportés par les composants
 * et par `lib/demo/` : les composants les réexportent pour ne rien casser.
 */

export type IncidentStatus = "open" | "acknowledged" | "escalated" | "resolved";

export interface SourceRef {
  service: Service;
  name: string;
}

export interface Incident {
  id: string;
  severity: Severity;
  title: string;
  /** ISO 8601 */
  detectedAt: string;
  source: SourceRef;
  cve?: string;
  ip?: string;
}

export type SourceStatus = "online" | "offline" | "syncing" | "error";

export interface Source {
  id: string;
  service: Service;
  /** Nom affiché : "Production", "Org acme-corp"… */
  name: string;
  /** Identifiant technique du compte/projet/org (donnée brute → mono). */
  account: string;
  status: SourceStatus;
  /** ISO 8601, ou `null` tant qu'aucune synchronisation n'a eu lieu. */
  lastSyncAt: string | null;
  /** Message d'erreur actionnable, affiché si status === "error". */
  error?: string;
  /** Source en ligne dont une fonctionnalité est indisponible : à lire, pas une erreur. */
  notice?: string;
  /** Source de démonstration : données fictives. */
  demo?: true;
}

export interface TimelineEvent {
  id: string;
  /** ISO 8601 */
  at: string;
  title: string;
  source: SourceRef;
  /** L'événement qui a déclenché l'incident : dot plus gros et coloré. */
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
  /** Bloc mono : ce qui est touché (données, comptes, ressources…). */
  exposed: { heading: string; lines: string[] };
}

/** Le contenu propre à un incident ; l'incident lui-même vient de la liste. */
export interface IncidentBody {
  summary: AiSummaryData;
  timeline: TimelineEvent[];
  /** 2 à 4 raisons pour lesquelles l'incident est jugé suspect. */
  reasoning: string[];
  playbook: PlaybookStep[];
}

export interface IncidentDetailData extends IncidentBody {
  incident: Incident;
  status: IncidentStatus;
  /** « Résumé IA » seulement si le texte vient d'un modèle. */
  textSource: "template" | "llm";
}
