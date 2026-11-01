import Link from "next/link";
import { ArrowRight } from "lucide-react";

/** Aperçu de la carte des attaques. Placeholder : le globe arrive plus tard. */
export function MapPreview({ href }: { href: string }) {
  return (
    <section
      aria-labelledby="map-preview-title"
      className="flex h-[180px] flex-col items-center justify-center gap-4 text-center rounded-card border border-line bg-bg-elevated p-5 transition-colors duration-micro ease-out hover:border-line-hover"
    >
      <div className="flex flex-col items-center gap-1">
        <h2 id="map-preview-title" className="text-subtitle font-semibold text-fg">
          Carte des attaques
        </h2>
        <p className="text-body-sm text-fg-secondary">
          Origine géographique des tentatives d&apos;intrusion des dernières 24 h.
        </p>
      </div>
      <Link
        href={href}
        className="inline-flex items-center gap-1.5 text-body-sm font-medium text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/30"
      >
        Voir la carte
        <ArrowRight aria-hidden="true" className="size-4" />
      </Link>
    </section>
  );
}
