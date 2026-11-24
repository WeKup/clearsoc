"use client";

import { useState } from "react";
import { FormError } from "@/components/auth/FormError";
import { Button } from "@/components/atoms/Button";
import { api } from "@/lib/api/browser";
import type { ApiWebhookSecret } from "@/lib/types";
import type { Source } from "@/lib/view-types";
import { ModalShell } from "./ModalShell";
import { problemsFrom } from "./problems";
import { SecretReveal } from "./SecretReveal";

interface RotateSecretModalProps {
  source: Source;
  webhookBaseUrl: string;
  onClose: () => void;
}

/**
 * Nouveau secret d'un webhook : confirmation (l'ancien cesse de fonctionner aussitôt), puis
 * affichage unique du nouveau, comme à la création. Le secret reste dans l'état local.
 */
export function RotateSecretModal({ source, webhookBaseUrl, onClose }: RotateSecretModalProps) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<{ url: string; secret: string } | null>(null);

  async function rotate() {
    if (pending) return;
    setPending(true);
    setError(null);
    try {
      const result = await api.post<ApiWebhookSecret>(`/sources/${source.id}/rotate-secret`);
      setRevealed({
        url: new URL(result.ingestPath, webhookBaseUrl).href,
        secret: result.secret,
      });
    } catch (err) {
      setError(problemsFrom(err, "Le secret n'a pas pu être renouvelé.").form ?? null);
    } finally {
      setPending(false);
    }
  }

  return (
    <ModalShell
      title="Nouveau secret"
      description={revealed ? "Secret renouvelé. Notez-le maintenant." : `Webhook « ${source.name} ».`}
      onClose={onClose}
      step={revealed ? "secret" : "confirm"}
    >
      {revealed ? (
        <SecretReveal url={revealed.url} secret={revealed.secret} onDone={onClose} />
      ) : (
        <div className="mt-6 flex flex-col gap-4">
          <p className="text-body-sm text-fg">
            L&apos;ancien secret cesse de fonctionner immédiatement : les expéditeurs qui l&apos;utilisent
            seront refusés jusqu&apos;à ce qu&apos;ils reçoivent le nouveau.
          </p>
          <FormError id="rotate-error" message={error} />
          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" disabled={pending} onClick={onClose} data-autofocus="">
              Annuler
            </Button>
            <Button variant="danger" loading={pending} onClick={rotate}>
              Renouveler le secret
            </Button>
          </div>
        </div>
      )}
    </ModalShell>
  );
}
