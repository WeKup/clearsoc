"use client";

import { useEffect, useRef } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowUpRight, Check, CircleCheck } from "lucide-react";
import { Badge } from "@/components/atoms/Badge";
import { Button } from "@/components/atoms/Button";
import { ServiceLogo, SERVICE_NAME } from "@/components/atoms/ServiceLogo";
import type { Incident } from "@/components/molecules/IncidentCard";
import { SeverityBadge } from "@/components/molecules/SeverityBadge";
import { formatTimestampUtc } from "@/lib/format";
import type { IncidentStatus } from "@/lib/view-types";

export type IncidentAction = "acknowledge" | "resolve" | "escalate";

/** Retour affiché sous les boutons : « déjà fait » n'est pas une erreur. */
export interface ActionFeedback {
  kind: "already" | "error";
  text: string;
}

interface IncidentHeaderProps {
  incident: Incident;
  /** Statut courant, tenu par le parent (serveur → écran). */
  status: IncidentStatus;
  /** Action en cours d'envoi : son bouton charge, les autres sont inactifs. */
  pending: IncidentAction | null;
  feedback: ActionFeedback | null;
  onAction: (action: IncidentAction) => void;
}

const STATUS_LABEL: Record<IncidentStatus, string> = {
  open: "Ouvert",
  acknowledged: "Pris en charge",
  escalated: "Escaladé",
  resolved: "Résolu",
};

/** Titre, sévérité, source, date, et les trois actions de traitement. */
export function IncidentHeader({ incident, status, pending, feedback, onAction }: IncidentHeaderProps) {
  const { title, severity, detectedAt, source, ip, cve } = incident;
  const resolved = status === "resolved";

  // Un bouton qui devient disabled perd le focus : on le porte sur le statut, qui est alors annoncé.
  const statusRef = useRef<HTMLSpanElement>(null);
  const previousStatus = useRef(status);
  useEffect(() => {
    if (previousStatus.current !== status) statusRef.current?.focus();
    previousStatus.current = status;
  }, [status]);

  return (
    <header className="flex flex-col gap-4">
      <Link
        href="/incidents"
        className="inline-flex items-center gap-1.5 self-start text-body-sm text-fg-secondary no-underline transition-colors duration-micro ease-out hover:text-fg hover:no-underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
      >
        <ArrowLeft aria-hidden="true" className="size-4" />
        Incidents
      </Link>

      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex min-w-0 flex-col gap-3">
          <h1 className="text-title font-semibold text-fg sm:text-heading">{title}</h1>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-body-sm text-fg-secondary">
            <SeverityBadge severity={severity} />
            <span ref={statusRef} tabIndex={-1} className="rounded-badge focus:outline-none focus-visible:ring-2 focus-visible:ring-fg/50">
              <span className="sr-only">Statut : </span>
              <Badge
                variant={resolved ? "safe" : "neutral"}
                className={resolved ? undefined : "bg-white/[0.06] text-fg-secondary"}
              >
                {STATUS_LABEL[status]}
              </Badge>
            </span>
            <span className="inline-flex items-center gap-2">
              <ServiceLogo service={source.service} size="sm" />
              <span>
                <span className="sr-only">{SERVICE_NAME[source.service]}, </span>
                {source.name}
              </span>
            </span>
            {cve ? <span className="font-mono text-fg">{cve}</span> : null}
            {ip ? <span className="font-mono">{ip}</span> : null}
            <time dateTime={detectedAt} className="font-mono text-fg-secondary">
              {formatTimestampUtc(detectedAt)}
            </time>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button
            variant="primary"
            icon={<Check />}
            loading={pending === "acknowledge"}
            disabled={status !== "open" || (pending !== null && pending !== "acknowledge")}
            onClick={() => onAction("acknowledge")}
          >
            Acknowledge
          </Button>
          <Button
            variant="secondary"
            icon={<CircleCheck />}
            loading={pending === "resolve"}
            disabled={resolved || (pending !== null && pending !== "resolve")}
            onClick={() => onAction("resolve")}
          >
            Resolve
          </Button>
          <Button
            variant="danger"
            icon={<ArrowUpRight className="opacity-70" />}
            loading={pending === "escalate"}
            disabled={status === "escalated" || resolved || (pending !== null && pending !== "escalate")}
            onClick={() => onAction("escalate")}
          >
            Escalate
          </Button>
        </div>
      </div>

      {/* « Déjà fait » (409) et erreurs : annoncés, en texte secondaire, jamais en rouge. */}
      <p role="status" className="text-body-sm text-fg-secondary empty:hidden">
        {feedback ? feedback.text : null}
      </p>
    </header>
  );
}
