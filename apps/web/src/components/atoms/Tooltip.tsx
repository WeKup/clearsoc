"use client";

import {
  cloneElement,
  isValidElement,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type PointerEvent,
  type ReactElement,
} from "react";
import { cn } from "@/lib/cn";

type Side = "top" | "bottom" | "left" | "right";

const SIDE_CLASSES: Record<Side, string> = {
  top: "bottom-full left-1/2 mb-2 -translate-x-1/2",
  bottom: "top-full left-1/2 mt-2 -translate-x-1/2",
  left: "right-full top-1/2 mr-2 -translate-y-1/2",
  right: "left-full top-1/2 ml-2 -translate-y-1/2",
};

interface TooltipProps {
  /** Texte court. Le tooltip complète le label du déclencheur, il ne le remplace pas. */
  content: string;
  /** Un seul élément focusable (bouton, lien…). */
  children: ReactElement<{ "aria-describedby"?: string }>;
  side?: Side;
  /** Délai avant ouverture au survol (ms). Le focus clavier ouvre sans délai. */
  delay?: number;
}

export function Tooltip({ content, children, side = "top", delay = 300 }: TooltipProps) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clear = useCallback(() => {
    if (timer.current) {
      clearTimeout(timer.current);
      timer.current = null;
    }
  }, []);

  const show = useCallback(
    (wait: number) => {
      clear();
      if (wait === 0) setOpen(true);
      else timer.current = setTimeout(() => setOpen(true), wait);
    },
    [clear],
  );

  const hide = useCallback(() => {
    clear();
    setOpen(false);
  }, [clear]);

  useEffect(() => clear, [clear]);

  // Escape ferme le tooltip sans bouger le focus (WCAG 1.4.13)
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") hide();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, hide]);

  const onPointerEnter = (e: PointerEvent) => {
    if (e.pointerType === "touch") return; // pas de tooltip au toucher
    show(delay);
  };

  const trigger = isValidElement(children)
    ? cloneElement(children, { "aria-describedby": open ? id : undefined })
    : children;

  return (
    <span
      className="relative inline-flex"
      onPointerEnter={onPointerEnter}
      onPointerLeave={hide}
      onFocus={() => show(0)}
      onBlur={hide}
    >
      {trigger}
      {open ? (
        <span
          id={id}
          role="tooltip"
          className={cn(
            "pointer-events-none absolute z-50 w-max max-w-[240px] rounded-badge bg-bg-well px-2 py-1 text-caption text-fg",
            "animate-enter-small motion-reduce:animate-fade-in-small",
            SIDE_CLASSES[side],
          )}
        >
          {content}
        </span>
      ) : null}
    </span>
  );
}
