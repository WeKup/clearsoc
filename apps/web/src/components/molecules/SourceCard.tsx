"use client";

import { motion } from "framer-motion";
import { cn } from "@/lib/cn";
import { formatTimestampUtc } from "@/lib/format";
import { useEntrance } from "@/components/EntranceProvider";
import { cardHover, cardRestStyle, listItem } from "@/utils/motion";
import { Badge } from "@/components/atoms/Badge";
import { ServiceLogo, type Service } from "@/components/atoms/ServiceLogo";
import { StatusDot, type DotStatus } from "@/components/atoms/StatusDot";

export interface Source {
  id: string;
  service: Service;
  /** Nom affiché : "Production", "Org acme-corp"… */
  name: string;
  /** Identifiant technique du compte/projet/org (donnée brute → mono). */
  account: string;
  status: DotStatus;
  /** ISO 8601 */
  lastSyncAt: string;
  /** Message d'erreur actionnable, affiché si status === "error". */
  error?: string;
}

interface SourceCardProps {
  source: Source;
  /** Rang dans la grille : pilote le délai d'entrée (listItem). */
  index?: number;
  /** Force l'animation d'entrée (card ajoutée après le chargement de la page). */
  enter?: boolean;
  /** Si fourni, la card entière est un lien (et réagit au survol). */
  href?: string;
}

/** Le statut se sent : voile vert 2 % (en ligne) ou rouge 2 % (erreur) sur le fond de la card. */
const STATUS_TINT: Partial<Record<DotStatus, string>> = {
  online: "bg-tint-online",
  error: "bg-tint-error",
};

export function SourceCard({ source, index = 0, enter, href }: SourceCardProps) {
  const pageEntrance = useEntrance();
  const entrance = enter ?? pageEntrance;
  const { id, service, name, account, status, lastSyncAt, error } = source;
  const titleId = `source-${id}-title`;

  return (
    <motion.article
      aria-labelledby={titleId}
      {...(entrance ? listItem(index) : { initial: false as const })}
      {...(href ? cardHover : {})}
      style={href ? cardRestStyle : undefined}
      className={cn(
        "relative flex flex-col gap-4 rounded-card border border-line bg-bg-elevated p-5",
        STATUS_TINT[status],
        href &&
          "transition-[background-color] duration-micro ease-out hover:bg-bg-subtle has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-fg/50",
      )}
    >
      <div className="flex items-start gap-3">
        <ServiceLogo service={service} />
        <div className="flex min-w-0 flex-1 flex-col">
          <h3 id={titleId} className="truncate text-body font-medium text-fg">
            {href ? (
              <a
                href={href}
                className="focus-visible:outline-none after:absolute after:inset-0 after:content-['']"
              >
                {name}
              </a>
            ) : (
              name
            )}
          </h3>
          <p className="truncate font-mono text-caption text-fg-secondary">{account}</p>
        </div>
        {/* En erreur, le badge porte la sévérité : il remplace le point + libellé. */}
        {status === "error" ? (
          <Badge variant="critical">Erreur</Badge>
        ) : (
          <StatusDot status={status} showLabel />
        )}
      </div>

      {status === "error" && error ? (
        <div className="flex flex-col gap-1">
          <p className="text-caption font-medium text-fg-secondary">
            Synchronisation interrompue
          </p>
          <p className="text-body-sm text-fg-secondary">{error}</p>
        </div>
      ) : null}

      <p className="flex items-baseline justify-between gap-2 text-body-sm text-fg-secondary">
        <span>Dernière synchro</span>
        <time dateTime={lastSyncAt} className="font-mono text-fg">
          {formatTimestampUtc(lastSyncAt)}
        </time>
      </p>
    </motion.article>
  );
}
