import { cn } from "@/lib/cn";

export type Service = "aws" | "gcp" | "github";

export const SERVICE_NAME: Record<Service, string> = {
  aws: "Amazon Web Services",
  gcp: "Google Cloud",
  github: "GitHub",
};

const SERVICE_MARK: Record<Service, string> = {
  aws: "AWS",
  gcp: "GCP",
  github: "GH",
};

/** Fond teinté (15 %) + texte à la couleur de la marque : orange AWS, bleu GCP, blanc GitHub. */
const SERVICE_TINT: Record<Service, string> = {
  aws: "bg-brand-aws/15 text-brand-aws",
  gcp: "bg-brand-gcp/15 text-brand-gcp",
  github: "bg-brand-github/10 text-brand-github",
};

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
        SERVICE_TINT[service],
        size === "md" ? "size-10 text-caption" : "size-5 rounded-badge text-[9px]",
        className,
      )}
    >
      {SERVICE_MARK[service]}
    </span>
  );
}
