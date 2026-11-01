import type { Service } from "@/components/atoms/ServiceLogo";
import type { Incident } from "@/components/molecules/IncidentCard";

export interface TimelineEvent {
  id: string;
  /** ISO 8601 */
  at: string;
  title: string;
  source: { service: Service; name: string };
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

/** Le contenu propre à un incident ; l'incident lui-même vient de la liste du dashboard. */
export interface IncidentBody {
  summary: AiSummaryData;
  timeline: TimelineEvent[];
  /** 3-4 raisons pour lesquelles l'IA juge l'incident suspect. */
  reasoning: string[];
  playbook: PlaybookStep[];
}

export interface IncidentDetailData extends IncidentBody {
  incident: Incident;
}
