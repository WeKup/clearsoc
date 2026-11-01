import type { ReactNode } from "react";
import { CircleAlert } from "lucide-react";
import { cn } from "@/lib/cn";

/** Styles partagés par Input et Textarea (dark, focus ring blanc). */
export const controlClasses = cn(
  "w-full rounded-control bg-bg-well px-3 text-body text-fg placeholder:text-fg-secondary",
  "transition-[box-shadow,background-color] duration-micro ease-out",
  "hover:bg-bg-subtle",
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 focus-visible:ring-offset-2 focus-visible:ring-offset-bg",
  "disabled:cursor-not-allowed disabled:opacity-40",
  // Erreur : anneau blanc plus marqué + icône et message (jamais la couleur seule)
  "aria-[invalid=true]:ring-2 aria-[invalid=true]:ring-fg/60",
);

interface FieldProps {
  id: string;
  label?: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}

/** Label + hint + erreur reliés au contrôle via aria-describedby (côté appelant). */
export function Field({ id, label, hint, error, children }: FieldProps) {
  return (
    <div className="flex flex-col gap-2">
      {label ? (
        <label htmlFor={id} className="text-body-sm font-medium text-fg">
          {label}
        </label>
      ) : null}
      {children}
      {error ? (
        <p
          id={`${id}-error`}
          role="alert"
          className="flex items-start gap-2 text-body-sm text-fg"
        >
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          {error}
        </p>
      ) : hint ? (
        <p id={`${id}-hint`} className="text-body-sm text-fg-secondary">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

/** Calcule aria-describedby selon l'état (erreur prioritaire sur l'aide). */
export function describedBy(
  id: string,
  { hint, error }: { hint?: string; error?: string },
): string | undefined {
  if (error) return `${id}-error`;
  if (hint) return `${id}-hint`;
  return undefined;
}
