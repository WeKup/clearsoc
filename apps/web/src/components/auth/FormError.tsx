import { CircleAlert } from "lucide-react";

/** Erreur d'un formulaire entier, annoncée ; même style que l'erreur d'un champ (jamais la couleur seule). */
export function FormError({ id, message }: { id: string; message: string | null }) {
  return (
    <p id={id} role="alert" className="flex min-h-0 items-start gap-2 text-body-sm text-fg empty:hidden">
      {message ? (
        <>
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          {message}
        </>
      ) : null}
    </p>
  );
}
