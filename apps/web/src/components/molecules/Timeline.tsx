"use client";

import { motion } from "framer-motion";
import { cn } from "@/lib/cn";
import { formatTimestampUtc, formatTimeUtc } from "@/lib/format";
import type { TimelineEvent } from "@/lib/demo/incidents";
import { ServiceLogo, SERVICE_NAME } from "@/components/atoms/ServiceLogo";
import { listItem } from "@/utils/motion";

interface TimelineProps {
  events: TimelineEvent[];
  /** Rang de départ pour l'animation d'entrée. */
  startIndex?: number;
}

/** Heure seule, sauf quand l'événement tombe un autre jour que le précédent. */
function label(events: TimelineEvent[], i: number): string {
  const event = events[i]!;
  const previous = events[i - 1];
  const dayChanged = previous && previous.at.slice(0, 10) !== event.at.slice(0, 10);
  return dayChanged ? formatTimestampUtc(event.at) : formatTimeUtc(event.at);
}

/**
 * Ligne verticale discrète + un dot par événement. Le déclencheur a un dot plus gros,
 * coloré (sévérité critique) ; les autres sont neutres.
 */
export function Timeline({ events, startIndex = 0 }: TimelineProps) {
  return (
    <section aria-labelledby="timeline-title">
      <h2 id="timeline-title" className="mb-4 text-subtitle font-semibold text-fg">
        Chronologie
      </h2>
      <ol className="relative flex flex-col gap-3">
        <span
          aria-hidden="true"
          className="absolute bottom-3 left-[7px] top-3 w-px bg-line-strong"
        />
        {events.map((event, i) => (
          <motion.li
            key={event.id}
            {...listItem(startIndex + i)}
            className="relative pl-8"
          >
            <span
              aria-hidden="true"
              className={cn(
                "absolute top-4 rounded-full",
                event.trigger
                  ? "left-0 size-4 bg-severity-critical shadow-glow-critical"
                  : "left-[3px] size-2.5 border border-line-strong bg-bg-subtle",
              )}
            />
            <div className="rounded-card border border-line bg-bg-elevated p-4">
              <div className="flex items-center gap-2">
                <time dateTime={event.at} className="font-mono text-caption text-fg-secondary">
                  {label(events, i)}
                </time>
                {event.trigger ? (
                  <span className="text-caption font-medium text-severity-critical">
                    Déclencheur
                  </span>
                ) : null}
              </div>
              <p className="mt-1 text-body font-medium text-fg">{event.title}</p>
              <p className="mt-2 inline-flex items-center gap-2 text-body-sm text-fg-secondary">
                <ServiceLogo service={event.source.service} size="sm" />
                <span>
                  <span className="sr-only">{SERVICE_NAME[event.source.service]}, </span>
                  {event.source.name}
                </span>
              </p>
            </div>
          </motion.li>
        ))}
      </ol>
    </section>
  );
}
