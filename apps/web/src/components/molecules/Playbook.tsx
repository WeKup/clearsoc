"use client";

import { useState } from "react";
import { Check } from "lucide-react";
import { cn } from "@/lib/cn";
import type { PlaybookStep } from "@/lib/demo/incident-4821";

/** Étapes recommandées, cochables. L'état est local (démo) : pas de persistance. */
export function Playbook({ steps }: { steps: PlaybookStep[] }) {
  const [done, setDone] = useState<ReadonlySet<string>>(new Set());

  const toggle = (id: string) =>
    setDone((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <section
      aria-labelledby="playbook-title"
      className="rounded-card border border-line bg-bg-elevated p-5"
    >
      <header className="flex items-baseline justify-between gap-3">
        <h2 id="playbook-title" className="text-subtitle font-semibold text-fg">
          Actions recommandées
        </h2>
        <p className="font-mono text-caption text-fg-secondary" aria-live="polite">
          <span className="sr-only">Progression : </span>
          {done.size} / {steps.length}
        </p>
      </header>

      <ol className="mt-4 flex flex-col gap-1">
        {steps.map((step, i) => {
          const checked = done.has(step.id);
          return (
            <li key={step.id}>
              <label className="group flex cursor-pointer gap-3 rounded-control p-2 transition-colors duration-micro ease-out hover:bg-white/[0.02]">
                <span className="relative mt-0.5 size-4 shrink-0">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggle(step.id)}
                    className="peer absolute inset-0 size-4 cursor-pointer appearance-none rounded-badge border border-fg-secondary bg-transparent transition-colors duration-micro ease-out checked:border-transparent checked:bg-btn-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 focus-visible:ring-offset-2 focus-visible:ring-offset-bg-elevated"
                  />
                  <Check
                    aria-hidden="true"
                    strokeWidth={3}
                    className="pointer-events-none absolute inset-0 m-auto size-3 text-bg opacity-0 transition-opacity duration-micro ease-out peer-checked:opacity-100"
                  />
                </span>
                <span className="flex min-w-0 flex-col gap-0.5">
                  <span
                    className={cn(
                      "text-body-sm font-medium transition-colors duration-micro ease-out",
                      checked ? "text-fg-secondary line-through" : "text-fg",
                    )}
                  >
                    <span className="mr-2 font-mono text-fg-secondary">{i + 1}.</span>
                    {step.title}
                  </span>
                  <span className="text-body-sm text-fg-secondary">{step.description}</span>
                </span>
              </label>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
