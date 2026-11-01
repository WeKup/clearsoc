"use client";

import { motion } from "framer-motion";
import { cn } from "@/lib/cn";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { pulseGlow } from "@/utils/motion";

export type DotStatus = "online" | "offline" | "syncing" | "error";

const DOT_LABEL: Record<DotStatus, string> = {
  online: "En ligne",
  offline: "Hors ligne",
  syncing: "Synchronisation en cours",
  error: "Erreur",
};

const DOT_COLOR: Record<DotStatus, string> = {
  online: "bg-severity-safe shadow-glow-safe",
  offline: "bg-fg-muted",
  // Pas de couleur : blanc qui respire (le mouvement porte l'état)
  syncing: "bg-fg shadow-glow-neutral",
  error: "bg-severity-critical shadow-glow-critical",
};

interface StatusDotProps {
  status: DotStatus;
  /** Affiche le libellé à côté du point. Sinon, il reste accessible via aria-label. */
  showLabel?: boolean;
  className?: string;
}

export function StatusDot({ status, showLabel = false, className }: StatusDotProps) {
  const label = DOT_LABEL[status];
  const reduceMotion = usePrefersReducedMotion();
  const dotClass = cn("size-2 rounded-full", DOT_COLOR[status]);

  return (
    <span
      className={cn("inline-flex items-center gap-2", className)}
      {...(showLabel ? {} : { role: "img", "aria-label": label })}
    >
      {status === "syncing" && !reduceMotion ? (
        // Une boucle d'opacité n'est pas un transform : MotionConfig ne la coupe pas,
        // on la désactive donc nous-mêmes avec prefers-reduced-motion.
        <motion.span aria-hidden="true" className={dotClass} {...pulseGlow} />
      ) : (
        <span aria-hidden="true" className={dotClass} />
      )}
      {showLabel ? (
        <span className="text-body-sm text-fg-secondary">{label}</span>
      ) : null}
    </span>
  );
}
