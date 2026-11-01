"use client";

import { motion } from "framer-motion";
import { ChevronRight } from "lucide-react";
import { cn } from "@/lib/cn";
import { formatTimestampUtc } from "@/lib/format";
import { SEVERITY_HEX, type Severity } from "@/lib/severity";
import { useEntrance } from "@/components/EntranceProvider";
import { cardHover, cardRestStyle, listItem } from "@/utils/motion";
import { ServiceLogo, type Service, SERVICE_NAME } from "@/components/atoms/ServiceLogo";
import { SeverityBadge } from "./SeverityBadge";

export interface Incident {
  id: string;
  severity: Severity;
  title: string;
  /** ISO 8601 */
  detectedAt: string;
  source: { service: Service; name: string };
  cve?: string;
  ip?: string;
}

interface IncidentCardProps {
  incident: Incident;
  /** Lien vers le détail de l'incident. */
  href: string;
  /** Rang dans le feed : pilote le délai d'entrée (listItem). Joué au premier chargement seulement. */
  index?: number;
  /** Position/total pour role="feed" (aria-posinset / aria-setsize). */
  position?: number;
  total?: number;
}

/**
 * Accent de sévérité : seuls critique et warning marquent la card.
 * Critique : voile rouge 3 % + bordure gauche 2px. Warning : bordure gauche 2px.
 */
const ACCENT: Partial<Record<Severity, string>> = {
  critical: "border-l-2 border-l-severity-critical bg-tint-critical",
  warning: "border-l-2 border-l-severity-warning",
};

/** Ligne de feed façon Linear. Le titre est un lien étiré sur toute la carte. */
export function IncidentCard({ incident, href, index = 0, position, total }: IncidentCardProps) {
  const entrance = useEntrance();
  const { id, severity, title, detectedAt, source, cve, ip } = incident;
  const titleId = `incident-${id}-title`;
  const accentColor = ACCENT[severity] ? SEVERITY_HEX[severity] : undefined;

  // Le hover éclaircit la bordure ; la bordure gauche colorée, elle, ne bouge jamais.
  const hover = accentColor
    ? { whileHover: { ...cardHover.whileHover, borderLeftColor: accentColor } }
    : cardHover;

  return (
    <motion.article
      aria-labelledby={titleId}
      aria-posinset={position}
      aria-setsize={total}
      {...(entrance ? listItem(index) : { initial: false as const })}
      {...hover}
      style={cardRestStyle}
      className={cn(
        "group relative flex items-start gap-4 rounded-card border border-line bg-bg-elevated p-4",
        "transition-[background-color] duration-micro ease-out hover:bg-bg-subtle",
        "has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-fg/50",
        ACCENT[severity],
      )}
    >
      <SeverityBadge severity={severity} className="mt-0.5 shrink-0" />

      <div className="flex min-w-0 flex-1 flex-col gap-2">
        <h3 id={titleId} className="text-body font-medium text-fg">
          <a
            href={href}
            className="focus-visible:outline-none after:absolute after:inset-0 after:content-['']"
          >
            {title}
          </a>
        </h3>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-body-sm text-fg-secondary">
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

      {/* #333, invisible au repos ; apparaît au survol (et au focus clavier, pour ne pas le cacher à ceux qui n'ont pas de souris). */}
      <ChevronRight
        aria-hidden="true"
        className="mt-1 size-4 shrink-0 text-line-strong opacity-0 transition-opacity duration-micro ease-out group-focus-within:opacity-100 group-hover:opacity-100"
      />
    </motion.article>
  );
}
