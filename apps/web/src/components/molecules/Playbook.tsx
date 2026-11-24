"use client";

import { useRef, useState } from "react";
import { Check } from "lucide-react";
import { api } from "@/lib/api/browser";
import { cn } from "@/lib/cn";
import type { ApiPlaybookProgress } from "@/lib/types";
import type { PlaybookStep } from "@/lib/view-types";

interface PlaybookProps {
  steps: PlaybookStep[];
  incidentId: string;
  /** Étapes déjà cochées (partagées par l'équipe, D-17). */
  initialDone: readonly string[];
}

/**
 * Étapes recommandées, cochables. Chaque coche est enregistrée (`PUT playbook-progress`,
 * qui remplace l'ensemble des étapes cochées) : mise à jour immédiate à l'écran, retour à
 * l'état confirmé par le serveur si l'appel échoue. Les appels partent l'un après l'autre,
 * jamais en parallèle, pour que la dernière coche l'emporte.
 */
export function Playbook({ steps, incidentId, initialDone }: PlaybookProps) {
  const [done, setDone] = useState<ReadonlySet<string>>(() => new Set(initialDone));
  const [failed, setFailed] = useState(false);
  const wanted = useRef<ReadonlySet<string>>(done);
  const confirmed = useRef<ReadonlySet<string>>(done);
  const queue = useRef<Promise<void>>(Promise.resolve());

  const save = () => {
    queue.current = queue.current.then(async () => {
      const target = wanted.current;
      if (sameSet(target, confirmed.current)) return;
      try {
        const saved = await api.put<ApiPlaybookProgress>(
          `/incidents/${incidentId}/playbook-progress`,
          { done: [...target] },
        );
        confirmed.current = new Set(saved.done);
      } catch {
        wanted.current = confirmed.current;
        setDone(confirmed.current);
        setFailed(true);
      }
    });
  };

  const toggle = (id: string) => {
    const next = new Set(wanted.current);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    wanted.current = next;
    setDone(next);
    setFailed(false);
    save();
  };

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

      <p role="alert" className="mt-3 text-body-sm text-fg-secondary empty:hidden">
        {failed ? "La progression n'a pas pu être enregistrée. La dernière coche a été annulée." : null}
      </p>
    </section>
  );
}

function sameSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const value of a) if (!b.has(value)) return false;
  return true;
}
