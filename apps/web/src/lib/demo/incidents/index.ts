import { incidents } from "@/lib/demo/dashboard";
import { INC_4806 } from "./inc-4806";
import { INC_4809 } from "./inc-4809";
import { INC_4811 } from "./inc-4811";
import { INC_4813 } from "./inc-4813";
import { INC_4815 } from "./inc-4815";
import { INC_4818 } from "./inc-4818";
import { INC_4819 } from "./inc-4819";
import { INC_4821 } from "./inc-4821";
import type { IncidentBody, IncidentDetailData } from "./types";

export type {
  AiSummaryData,
  IncidentBody,
  IncidentDetailData,
  PlaybookStep,
  TimelineEvent,
} from "./types";

const BODIES: Record<string, IncidentBody> = {
  "inc-4821": INC_4821,
  "inc-4819": INC_4819,
  "inc-4818": INC_4818,
  "inc-4815": INC_4815,
  "inc-4813": INC_4813,
  "inc-4811": INC_4811,
  "inc-4809": INC_4809,
  "inc-4806": INC_4806,
};

/**
 * Détail de chaque incident du feed. L'incident (titre, sévérité, source, date) vient de
 * la liste du dashboard, pour que les deux écrans ne puissent pas diverger.
 */
export const INCIDENT_DETAILS: Record<string, IncidentDetailData> = Object.fromEntries(
  incidents.flatMap((incident) => {
    const body = BODIES[incident.id];
    return body ? [[incident.id, { incident, ...body }] as const] : [];
  }),
);
