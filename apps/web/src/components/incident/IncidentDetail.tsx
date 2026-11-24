"use client";

import { useState } from "react";
import { motion } from "framer-motion";
import { AiSummary } from "@/components/molecules/AiSummary";
import { Playbook } from "@/components/molecules/Playbook";
import { ReasoningCard } from "@/components/molecules/ReasoningCard";
import { Timeline } from "@/components/molecules/Timeline";
import { api } from "@/lib/api/browser";
import { ApiRequestError } from "@/lib/api/client";
import { toDetail } from "@/lib/adapters";
import { loadIncident, type IncidentData } from "@/lib/api/loaders";
import { useLive } from "@/lib/realtime/live";
import type { ApiIncidentDetail, ApiIncidentStatusChange } from "@/lib/types";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import type { IncidentDetailData, IncidentStatus } from "@/lib/view-types";
import { fadeSlideUpDelayed, fadeSlideUpDelayedReduced } from "@/utils/motion";
import { IncidentHeader, type ActionFeedback, type IncidentAction } from "./IncidentHeader";
import { ResponseActions } from "./ResponseActions";

const STATUS_DONE: Record<IncidentStatus, string> = {
  open: "ouvert",
  acknowledged: "pris en charge",
  escalated: "escaladé",
  resolved: "résolu",
};

interface IncidentDetailProps {
  data: IncidentDetailData;
  /** Étapes du playbook déjà cochées. */
  initialDone: readonly string[];
}

const NO_STEPS: readonly string[] = [];

/**
 * Desktop : 2 colonnes (65 % / 35 %) — résumé + chronologie à gauche, raisonnement +
 * playbook + actions à droite. Mobile : tout empilé dans le même ordre.
 * Apparition : header → résumé → (timeline en listItem) → colonne droite.
 */
export function IncidentDetail({ data: initialData, initialDone }: IncidentDetailProps) {
  const reduced = usePrefersReducedMotion();
  const section = reduced ? fadeSlideUpDelayedReduced : fadeSlideUpDelayed;

  // Relu quand CET incident change (collègue, agent) ou sur `reset`.
  const id = initialData.incident.id;
  const live: IncidentData = useLive(
    { data: initialData, done: [...(initialDone ?? NO_STEPS)] },
    () => loadIncident(api.get, id),
    (message) => message.type !== "source.updated" && message.id === id,
  );
  const { data, done } = live;
  const { incident } = data;

  const [status, setStatus] = useState<IncidentStatus>(data.status);
  const [seen, setSeen] = useState(live);
  if (live !== seen) {
    setSeen(live);
    setStatus(live.data.status);
  }
  const [pending, setPending] = useState<IncidentAction | null>(null);
  const [feedback, setFeedback] = useState<ActionFeedback | null>(null);

  async function onAction(action: IncidentAction) {
    if (pending) return;
    setPending(action);
    setFeedback(null);
    try {
      const changed = await api.post<ApiIncidentStatusChange>(`/incidents/${incident.id}/${action}`);
      setStatus(changed.status);
    } catch (error) {
      if (error instanceof ApiRequestError && error.status === 409 && error.code === "invalid_transition") {
        // Déjà fait (souvent par un collègue) : ce n'est pas une erreur. On relit l'incident.
        try {
          const fresh = toDetail(await api.get<ApiIncidentDetail>(`/incidents/${incident.id}`));
          setStatus(fresh.status);
          setFeedback({ kind: "already", text: `Déjà fait : cet incident est ${STATUS_DONE[fresh.status]}.` });
        } catch {
          setFeedback({ kind: "error", text: "Statut à jour introuvable. Rechargez la page." });
        }
      } else {
        setFeedback({ kind: "error", text: "L'action n'a pas pu être enregistrée. Réessayez." });
      }
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <motion.div {...section(0)}>
        <IncidentHeader
          incident={incident}
          status={status}
          pending={pending}
          feedback={feedback}
          onAction={onAction}
        />
      </motion.div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[65fr_35fr] lg:items-start lg:gap-x-8">
        <div className="flex min-w-0 flex-col gap-6">
          <motion.div {...section(1)}>
            <AiSummary summary={data.summary} severity={incident.severity} textSource={data.textSource} />
          </motion.div>
          <Timeline events={data.timeline} startIndex={3} />
        </div>

        <div className="flex min-w-0 flex-col gap-6">
          <motion.div {...section(2)}>
            <ReasoningCard reasons={data.reasoning} />
          </motion.div>
          <motion.div {...section(3)}>
            <Playbook
              key={done.join(",")}
              steps={data.playbook}
              incidentId={incident.id}
              initialDone={done}
            />
          </motion.div>
          <motion.div {...section(4)}>
            <ResponseActions incidentId={incident.id} ip={incident.ip} />
          </motion.div>
        </div>
      </div>
    </div>
  );
}
