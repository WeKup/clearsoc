"use client";

import { Loader2 } from "lucide-react";
import { useEffect } from "react";
import { refreshSession } from "@/lib/api/browser";

/**
 * Reprise silencieuse : le jeton d'accès a expiré mais la session est ouverte. Le cookie de
 * refresh n'est envoyé qu'à `/api/v1/auth/refresh`, donc seul le navigateur peut le faire
 * (sérialisé entre onglets). Succès : retour à la page demandée ; échec : connexion.
 */
export function ResumeSession({ next }: { next: string }) {
  useEffect(() => {
    let cancelled = false;
    void refreshSession().then((ok) => {
      if (cancelled) return;
      window.location.replace(ok ? next : `/login?next=${encodeURIComponent(next)}`);
    });
    return () => {
      cancelled = true;
    };
  }, [next]);

  return (
    <p role="status" className="flex items-center justify-center gap-2 text-body-sm text-fg-secondary">
      <Loader2 aria-hidden="true" className="size-4 animate-spin text-fg motion-reduce:animate-none" />
      Reprise de la session…
    </p>
  );
}
