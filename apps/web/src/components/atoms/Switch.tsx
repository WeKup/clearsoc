"use client";

import { cn } from "@/lib/cn";

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  /** Id de l'élément qui nomme le switch (le libellé visible). */
  labelledBy: string;
  /** Id de l'élément qui le décrit. */
  describedBy?: string;
  className?: string;
}

/**
 * Interrupteur on/off. Pas de couleur d'accent : allumé = blanc (comme le bouton primary),
 * éteint = contour gris. L'état est porté par `aria-checked`, pas par la seule couleur :
 * la position du bouton change aussi.
 */
export function Switch({ checked, onChange, labelledBy, describedBy, className }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border",
        "transition-[background-color,border-color] duration-micro ease-out",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 focus-visible:ring-offset-2 focus-visible:ring-offset-bg-elevated",
        checked ? "border-transparent bg-btn-primary" : "border-fg-secondary bg-transparent",
        className,
      )}
    >
      <span
        aria-hidden="true"
        className={cn(
          "pointer-events-none block size-3.5 rounded-full",
          "transition-[transform,background-color] duration-micro ease-out motion-reduce:transition-none",
          checked ? "translate-x-[18px] bg-bg" : "translate-x-[2px] bg-fg-secondary",
        )}
      />
    </button>
  );
}
