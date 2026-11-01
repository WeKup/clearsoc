import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ALL_NAV_ITEMS } from "@/lib/nav";

export const dynamicParams = false;

export function generateStaticParams() {
  // Uniquement les écrans sans page dédiée : sinon le placeholder écraserait /incidents, /sources, /map.
  return ALL_NAV_ITEMS.filter((i) => i.placeholder).map((i) => ({
    section: i.href.slice(1),
  }));
}

export function generateMetadata({ params }: { params: { section: string } }): Metadata {
  const item = ALL_NAV_ITEMS.find((i) => i.href === `/${params.section}`);
  return { title: item ? `${item.label} · ClearSOC` : "ClearSOC" };
}

/* Placeholder : les écrans arrivent dans les phases suivantes. */
export default function SectionPage({ params }: { params: { section: string } }) {
  const item = ALL_NAV_ITEMS.find((i) => i.href === `/${params.section}`);
  if (!item) notFound();

  return (
    <div className="px-4 py-8 sm:px-6">
      <h1 className="text-heading font-semibold">{item.label}</h1>
      <p className="mt-2 text-body text-fg-secondary">
        {item.soon ? "Bientôt disponible." : "Cet écran arrive dans une prochaine phase."}
      </p>
    </div>
  );
}
