"use client";

import type { ReactNode } from "react";
import { motion } from "framer-motion";
import { cn } from "@/lib/cn";
import { formatTimestampUtc } from "@/lib/format";
import { cardHover, cardRestStyle, listItem } from "@/utils/motion";
import { Badge } from "@/components/atoms/Badge";
import { ServiceLogo } from "@/components/atoms/ServiceLogo";
import { StatusDot, type DotStatus } from "@/components/atoms/StatusDot";
import type { Source } from "@/lib/view-types";

export type { Source };

interface SourceCardProps {
  source: Source;
  /** Rang dans la grille : pilote le délai d'entrée (listItem). */
  index?: number;
  /** Si fourni, la card entière est un lien (et réagit au survol). */
  href?: string;
  /** Actions propres à la source (remplacer les identifiants, nouveau secret…). */
  actions?: ReactNode;
}

/** Le statut se sent : voile vert 2 % (en ligne) ou rouge 2 % (erreur) sur le fond de la card. */
const STATUS_TINT: Partial<Record<DotStatus, string>> = {
  online: "bg-tint-online",
  error: "bg-tint-error",
};

export function SourceCard({ source, index = 0, href, actions }: SourceCardProps) {
  const { id, service, name, account, status, lastSyncAt, error, notice, demo } = source;
  const titleId = `source-${id}-title`;

  return (
    <motion.article
      aria-labelledby={titleId}
      {...listItem(index)}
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
        <div className="flex shrink-0 items-center gap-2">
          {/* Source de démonstration : ses données sont fictives. */}
          {demo ? <Badge variant="neutral" className="bg-white/[0.06] text-fg-secondary">Démo</Badge> : null}
          {/* En erreur, le badge porte la sévérité : il remplace le point + libellé. */}
          {status === "error" ? (
            <Badge variant="critical">Erreur</Badge>
          ) : (
            <StatusDot status={status} showLabel />
          )}
        </div>
      </div>

      {status === "error" && error ? (
        <div className="flex flex-col gap-1">
          <p className="text-caption font-medium text-fg-secondary">
            Synchronisation interrompue
          </p>
          <p className="text-body-sm text-fg-secondary">{error}</p>
        </div>
      ) : null}

      {/* Source en ligne dont une fonctionnalité manque : à lire, pas une erreur. */}
      {status !== "error" && notice ? (
        <div className="flex flex-col gap-1">
          <p className="text-caption font-medium text-fg-secondary">À savoir</p>
          <p className="text-body-sm text-fg-secondary">{notice}</p>
        </div>
      ) : null}

      <p className="flex items-baseline justify-between gap-2 text-body-sm text-fg-secondary">
        <span>Dernière synchro</span>
        {lastSyncAt ? (
          <time dateTime={lastSyncAt} className="font-mono text-fg">
            {formatTimestampUtc(lastSyncAt)}
          </time>
        ) : (
          <span className="text-fg-secondary">Pas encore synchronisée</span>
        )}
      </p>

      {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
    </motion.article>
  );
}
