import { cn } from "@/lib/cn";
import { SERVICES, type Service } from "@/lib/services";

export type { Service };

/** Noms lisibles des services (lus dans la table unique `lib/services.ts`). */
export const SERVICE_NAME: Record<Service, string> = Object.fromEntries(
  Object.entries(SERVICES).map(([service, config]) => [service, config.name]),
) as Record<Service, string>;

interface ServiceLogoProps {
  service: Service;
  size?: "sm" | "md";
  className?: string;
}

/**
 * Pastille monogramme en Geist Mono. Remplaçable par les logos officiels
 * (SVG fournis par les marques) sans changer l'API du composant.
 */
export function ServiceLogo({ service, size = "md", className }: ServiceLogoProps) {
  return (
    <span
      role="img"
      aria-label={SERVICE_NAME[service]}
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded-control font-mono font-medium",
        SERVICES[service].tint,
        size === "md" ? "size-10 text-caption" : "size-5 rounded-badge text-[9px]",
        className,
      )}
    >
      {SERVICES[service].mark}
    </span>
  );
}
