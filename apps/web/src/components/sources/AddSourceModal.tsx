"use client";

import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { ArrowLeft, X } from "lucide-react";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { ServiceLogo, SERVICE_NAME, type Service } from "@/components/atoms/ServiceLogo";
import type { Source } from "@/components/molecules/SourceCard";

interface AddSourceModalProps {
  onClose: () => void;
  onAdd: (source: Source) => void;
}

const SERVICES: Service[] = ["aws", "gcp", "github"];

/** Champs propres à chaque service. GitHub n'a pas de région : on demande l'organisation. */
const FIELDS: Record<
  Service,
  {
    keyLabel: string;
    keyPlaceholder: string;
    keyHint: string;
    scopeLabel: string;
    scopePlaceholder: string;
  }
> = {
  aws: {
    keyLabel: "Clé d'accès",
    keyPlaceholder: "AKIAIOSFODNN7EXAMPLE",
    keyHint: "Nous ne demandons jamais de droits d'écriture.",
    scopeLabel: "Région",
    scopePlaceholder: "eu-west-3",
  },
  gcp: {
    keyLabel: "Clé de compte de service",
    keyPlaceholder: "clearsoc-reader@acme-analytics-prod.iam.gserviceaccount.com",
    keyHint: "Un compte de service avec le rôle Lecteur suffit.",
    scopeLabel: "Région",
    scopePlaceholder: "europe-west1",
  },
  github: {
    keyLabel: "Jeton d'accès",
    keyPlaceholder: "github_pat_11ABCDEFG0…",
    keyHint: "Jeton à granularité fine, en lecture seule.",
    scopeLabel: "Organisation",
    scopePlaceholder: "acme-corp",
  },
};

const FOCUSABLE =
  'button:not([disabled]), input:not([disabled]), [href], [tabindex]:not([tabindex="-1"])';

/**
 * Modale d'ajout de source : choix du service, puis clé + région.
 * Instantanée par design (aucune animation). La clé n'est jamais conservée :
 * seule la source créée (service, compte, statut) remonte à la page.
 */
export function AddSourceModal({ onClose, onAdd }: AddSourceModalProps) {
  const [service, setService] = useState<Service | null>(null);
  const [errors, setErrors] = useState<{ key?: string; scope?: string }>({});
  const dialogRef = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const titleId = useId();

  // À la fermeture, le focus retourne sur l'élément qui a ouvert la modale.
  useEffect(() => {
    previousFocus.current = document.activeElement as HTMLElement | null;
    return () => previousFocus.current?.focus();
  }, []);

  // À chaque étape, le focus va au premier contrôle.
  useEffect(() => {
    dialogRef.current?.querySelector<HTMLElement>("[data-autofocus]")?.focus();
  }, [service]);

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key !== "Tab") return;
    const nodes = dialogRef.current?.querySelectorAll<HTMLElement>(FOCUSABLE);
    if (!nodes?.length) return;
    const first = nodes[0]!;
    const last = nodes[nodes.length - 1]!;
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!service) return;
    const data = new FormData(e.currentTarget);
    const key = String(data.get("key") ?? "").trim();
    const scope = String(data.get("scope") ?? "").trim();
    const next = {
      key: key ? undefined : `Renseignez ${FIELDS[service].keyLabel.toLowerCase()}.`,
      scope: scope ? undefined : `Renseignez ${FIELDS[service].scopeLabel.toLowerCase()}.`,
    };
    setErrors(next);
    if (next.key || next.scope) return;

    onAdd({
      id: `src-${Date.now()}`,
      service,
      name: SERVICE_NAME[service],
      account: scope,
      status: "syncing",
      lastSyncAt: new Date().toISOString(),
    });
    onClose();
  };

  const fields = service ? FIELDS[service] : null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto px-4 py-[10vh]"
      onKeyDown={onKeyDown}
    >
      <div
        aria-hidden="true"
        onClick={onClose}
        className="fixed inset-0 bg-black/50 backdrop-blur-overlay backdrop-saturate-180"
      />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="relative w-full max-w-[480px] rounded-card border border-line bg-bg-elevated p-6"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <h2 id={titleId} className="text-title font-semibold text-fg">
              Ajouter une source
            </h2>
            <p className="text-body-sm text-fg-secondary">
              {service
                ? `Connexion à ${SERVICE_NAME[service]}.`
                : "Choisissez le service à connecter."}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer"
            className="-mr-2 -mt-2 inline-flex size-9 items-center justify-center rounded-control text-fg-secondary transition-colors duration-micro ease-out hover:bg-white/[0.04] hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
          >
            <X aria-hidden="true" className="size-4" />
          </button>
        </div>

        {!fields ? (
          <ul className="mt-6 flex flex-col gap-2">
            {SERVICES.map((s, i) => (
              <li key={s}>
                <button
                  type="button"
                  data-autofocus={i === 0 ? "" : undefined}
                  onClick={() => setService(s)}
                  className="flex w-full items-center gap-3 rounded-control border border-line bg-bg-well p-3 text-left text-body font-medium text-fg transition-colors duration-micro ease-out hover:border-line-hover hover:bg-bg-subtle focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
                >
                  <ServiceLogo service={s} />
                  {SERVICE_NAME[s]}
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <form onSubmit={onSubmit} noValidate className="mt-6 flex flex-col gap-4">
            <Input
              key={`${service}-key`}
              name="key"
              data-autofocus=""
              label={fields.keyLabel}
              hint={fields.keyHint}
              error={errors.key}
              placeholder={fields.keyPlaceholder}
              type="password"
              autoComplete="off"
              spellCheck={false}
              mono
            />
            <Input
              key={`${service}-scope`}
              name="scope"
              label={fields.scopeLabel}
              error={errors.scope}
              placeholder={fields.scopePlaceholder}
              autoComplete="off"
              spellCheck={false}
              mono
            />
            <div className="mt-2 flex items-center justify-between gap-2">
              <Button
                variant="secondary"
                icon={<ArrowLeft />}
                onClick={() => {
                  setService(null);
                  setErrors({});
                }}
              >
                Retour
              </Button>
              <Button type="submit">Connecter</Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
