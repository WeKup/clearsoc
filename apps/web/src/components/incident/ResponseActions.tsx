"use client";

import { useId, useState, type FormEvent } from "react";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { api } from "@/lib/api/browser";
import { ApiRequestError } from "@/lib/api/client";
import type { ApiPreparedAction, ApiResponseActionId } from "@/lib/types";

interface ActionSpec {
  id: ApiResponseActionId;
  title: string;
  field: "accessKeyId" | "ip" | "resource";
  label: string;
  placeholder: string;
  /** Contrôle côté navigateur ; l'API reste seule juge (même règle, plus stricte pour l'IP). */
  check: (value: string) => string | null;
}

const ACCESS_KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{16}$/;
const RESOURCE = /^[A-Za-z0-9][A-Za-z0-9._:/+=@-]{0,254}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9A-Fa-f:]{2,39}$/;

const SPECS: readonly ActionSpec[] = [
  {
    id: "ACTION_DISABLE_ACCESS_KEY",
    title: "Désactiver une clé d'accès",
    field: "accessKeyId",
    label: "Identifiant de la clé",
    placeholder: "AKIAIOSFODNN7EXAMPLE",
    check: (v) =>
      ACCESS_KEY_ID.test(v)
        ? null
        : "Identifiant de clé attendu (AKIA… ou ASIA…, 20 caractères). Ne saisissez jamais la clé secrète.",
  },
  {
    id: "ACTION_BLOCK_IP",
    title: "Bloquer une adresse IP",
    field: "ip",
    label: "Adresse IP",
    placeholder: "185.220.101.34",
    check: (v) => (IPV4.test(v) || (v.includes(":") && IPV6.test(v)) ? null : "Adresse IP invalide."),
  },
  {
    id: "ACTION_CLOSE_PUBLIC_ACCESS",
    title: "Fermer un accès public",
    field: "resource",
    label: "Ressource (nom ou ARN)",
    placeholder: "acme-backups",
    check: (v) => (RESOURCE.test(v) ? null : "Nom ou ARN de ressource invalide."),
  },
];

function messageFor(error: unknown): string {
  if (error instanceof ApiRequestError) {
    if (error.code === "target_not_in_incident") {
      return "Cette cible ne fait pas partie de l'incident : rien n'a été préparé.";
    }
    if (error.status === 422) return "Valeur refusée par ClearSOC : vérifiez la saisie.";
    if (error.status === 429) return "Trop de demandes. Réessayez dans un instant.";
  }
  return "L'action n'a pas pu être préparée. Réessayez.";
}

/**
 * Actions de réponse : le front n'envoie que l'identifiant de l'action et ses paramètres
 * validés, puis affiche l'aperçu renvoyé. Rien n'est exécuté : ni ici, ni côté serveur.
 */
export function ResponseActions({ incidentId, ip }: { incidentId: string; ip?: string }) {
  return (
    <section
      aria-labelledby="actions-title"
      className="rounded-card border border-line bg-bg-elevated p-5"
    >
      <header className="flex flex-col gap-1">
        <h2 id="actions-title" className="text-subtitle font-semibold text-fg">
          Actions de réponse
        </h2>
        <p className="text-body-sm text-fg-secondary">
          Préparez une action pour en voir l&apos;aperçu. Aperçu seulement : ClearSOC
          n&apos;exécute rien pour l&apos;instant, l&apos;action reste à faire chez votre
          fournisseur.
        </p>
      </header>
      <ul className="mt-4 flex flex-col gap-5">
        {SPECS.map((spec) => (
          <li key={spec.id}>
            <ActionForm spec={spec} incidentId={incidentId} initial={spec.field === "ip" ? ip : undefined} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function ActionForm({
  spec,
  incidentId,
  initial,
}: {
  spec: ActionSpec;
  incidentId: string;
  initial?: string;
}) {
  const [value, setValue] = useState(initial ?? "");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [prepared, setPrepared] = useState<ApiPreparedAction | null>(null);
  const previewId = useId();

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const trimmed = value.trim();
    const problem = spec.check(trimmed);
    setPrepared(null);
    if (problem) {
      setError(problem);
      return;
    }
    setError(undefined);
    setPending(true);
    try {
      const result = await api.post<ApiPreparedAction>(`/incidents/${incidentId}/actions`, {
        actionId: spec.id,
        params: { [spec.field]: trimmed },
      });
      setPrepared(result);
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-3">
      <h3 className="text-body-sm font-medium text-fg">{spec.title}</h3>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start">
        <div className="min-w-0 flex-1">
          <Input
            aria-label={spec.label}
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              setError(undefined);
              setPrepared(null);
            }}
            placeholder={spec.placeholder}
            error={error}
            autoComplete="off"
            spellCheck={false}
            maxLength={255}
            mono
          />
        </div>
        <Button type="submit" variant="secondary" loading={pending}>
          Préparer
        </Button>
      </div>
      {prepared ? (
        <div
          id={previewId}
          role="status"
          className="flex flex-col gap-1 rounded-control bg-bg-well px-3 py-2 text-body-sm"
        >
          <p className="text-caption font-medium text-fg-secondary">Aperçu, non exécuté</p>
          <p className="font-mono text-fg">{prepared.preview}</p>
        </div>
      ) : null}
    </form>
  );
}
