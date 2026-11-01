"use client";

import { useId, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/cn";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { expandCollapse, expandCollapseReduced } from "@/utils/motion";

/** Raisonnement de l'IA, pliable, fermé par défaut. */
export function ReasoningCard({ reasons }: { reasons: string[] }) {
  const [open, setOpen] = useState(false);
  const reduced = usePrefersReducedMotion();
  const panelId = useId();

  return (
    <section className="rounded-card border border-line bg-bg-elevated">
      <h2>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={panelId}
          onClick={() => setOpen((o) => !o)}
          className="flex w-full items-center justify-between gap-3 rounded-card p-5 text-left text-subtitle font-semibold text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
        >
          Pourquoi c&apos;est suspect
          <ChevronDown
            aria-hidden="true"
            className={cn(
              "size-4 shrink-0 text-fg-secondary transition-transform duration-medium ease-out motion-reduce:transition-none",
              open && "rotate-180",
            )}
          />
        </button>
      </h2>

      <AnimatePresence initial={false}>
        {open ? (
          <motion.div
            key="panel"
            id={panelId}
            {...(reduced ? expandCollapseReduced : expandCollapse)}
            className="overflow-hidden"
          >
            <ul className="flex flex-col gap-3 px-5 pb-5">
              {reasons.map((reason) => (
                <li key={reason} className="flex gap-3 text-body-sm text-fg-secondary">
                  <span
                    aria-hidden="true"
                    className="mt-2 size-1 shrink-0 rounded-full bg-fg-muted"
                  />
                  {reason}
                </li>
              ))}
            </ul>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </section>
  );
}
