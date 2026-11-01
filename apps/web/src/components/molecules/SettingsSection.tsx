import { useId, type ReactNode } from "react";

interface SettingsSectionProps {
  title: string;
  description: string;
  children: ReactNode;
}

/** Bloc de la page Settings : titre, explication, contenu. Card standard. */
export function SettingsSection({ title, description, children }: SettingsSectionProps) {
  const titleId = useId();
  return (
    <section
      aria-labelledby={titleId}
      className="rounded-card border border-line bg-bg-elevated p-5 sm:p-6"
    >
      <h2 id={titleId} className="text-subtitle font-semibold text-fg">
        {title}
      </h2>
      <p className="mt-1 text-body-sm text-fg-secondary">{description}</p>
      <div className="mt-6">{children}</div>
    </section>
  );
}
