"use client";

import { useState, type FormEvent } from "react";
import { ArrowLeft } from "lucide-react";
import { Badge } from "@/components/atoms/Badge";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { Select } from "@/components/atoms/Select";
import { ServiceLogo, SERVICE_NAME } from "@/components/atoms/ServiceLogo";
import { api } from "@/lib/api/browser";
import { toSource } from "@/lib/adapters";
import { AWS_REGIONS, SERVICE_ORDER, SERVICES, type Service } from "@/lib/services";
import type { ApiConnector, ApiCreatedSource } from "@/lib/types";
import type { Source } from "@/lib/view-types";
import { FormError } from "@/components/auth/FormError";
import { ModalShell } from "./ModalShell";
import { problemsFrom, type FormProblems } from "./problems";
import { SecretReveal } from "./SecretReveal";

interface AddSourceModalProps {
  connectors: ApiConnector[];
  /** Origine publique de l'API, où le webhook est appelé (jamais par le front). */
  webhookBaseUrl: string;
  onClose: () => void;
  onAdd: (source: Source) => void;
}

const FORM_ID_ERROR = "add-source-error";
const NO_PROBLEMS: FormProblems = { fields: {} };

const text = (data: FormData, key: string) => String(data.get(key) ?? "").trim();

/**
 * Modale d'ajout de source : choix du service (GCP « Bientôt », désactivé), puis ses champs.
 * Instantanée par design. Les identifiants ne sont jamais conservés : le formulaire n'est
 * pas contrôlé, et seule la source créée remonte à la page. Pour un webhook, le secret
 * n'existe que dans l'écran final, et disparaît à la fermeture.
 */
export function AddSourceModal({ connectors, webhookBaseUrl, onClose, onAdd }: AddSourceModalProps) {
  const [service, setService] = useState<Service | null>(null);
  const [problems, setProblems] = useState<FormProblems>(NO_PROBLEMS);
  const [pending, setPending] = useState(false);
  const [revealed, setRevealed] = useState<{ url: string; secret: string } | null>(null);

  const permissions = connectors.find((c) => c.service === service)?.permissions ?? [];

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!service || pending) return;
    const data = new FormData(event.currentTarget);
    const body = buildBody(service, data);
    if ("missing" in body) {
      setProblems({ fields: body.missing });
      return;
    }
    setProblems(NO_PROBLEMS);
    setPending(true);
    try {
      const created = await api.post<ApiCreatedSource>("/sources", body.value);
      onAdd(toSource(created.source));
      if (created.webhook) {
        setRevealed({
          url: new URL(created.webhook.ingestPath, webhookBaseUrl).href,
          secret: created.webhook.secret,
        });
        setPending(false);
      } else {
        onClose();
      }
    } catch (error) {
      setProblems(problemsFrom(error, "La source n'a pas pu être créée."));
      setPending(false);
    }
  }

  const step = revealed ? "secret" : (service ?? "choose");
  const description = revealed
    ? "Source créée. Notez ces informations."
    : service
      ? `Connexion à ${SERVICE_NAME[service]}.`
      : "Choisissez le service à connecter.";

  return (
    <ModalShell title="Ajouter une source" description={description} onClose={onClose} step={step}>
      {revealed ? (
        <SecretReveal url={revealed.url} secret={revealed.secret} onDone={onClose} />
      ) : !service ? (
        <ul className="mt-6 flex flex-col gap-2">
          {SERVICE_ORDER.map((s, i) => {
            const available = SERVICES[s].available;
            return (
              <li key={s}>
                <button
                  type="button"
                  data-autofocus={i === 0 ? "" : undefined}
                  disabled={!available}
                  onClick={() => setService(s)}
                  className="flex w-full items-center gap-3 rounded-control border border-line bg-bg-well p-3 text-left text-body font-medium text-fg transition-colors duration-micro ease-out hover:border-line-hover hover:bg-bg-subtle focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:border-line disabled:hover:bg-bg-well"
                >
                  <ServiceLogo service={s} />
                  <span className="flex-1">{SERVICE_NAME[s]}</span>
                  {available ? null : <Badge variant="neutral">Bientôt</Badge>}
                </button>
              </li>
            );
          })}
        </ul>
      ) : (
        <form
          onSubmit={onSubmit}
          noValidate
          className="mt-6 flex flex-col gap-4"
          aria-describedby={FORM_ID_ERROR}
        >
          <Fields service={service} problems={problems.fields} permissions={permissions} />
          <FormError id={FORM_ID_ERROR} message={problems.form ?? null} />
          <div className="mt-2 flex items-center justify-between gap-2">
            <Button
              variant="secondary"
              icon={<ArrowLeft />}
              disabled={pending}
              onClick={() => {
                setService(null);
                setProblems(NO_PROBLEMS);
              }}
            >
              Retour
            </Button>
            <Button type="submit" loading={pending}>
              {service === "webhook" ? "Créer" : "Connecter"}
            </Button>
          </div>
        </form>
      )}
    </ModalShell>
  );
}

// --- Corps de la requête ---------------------------------------------------------------------

type Built = { value: Record<string, unknown> } | { missing: Record<string, string> };

function buildBody(service: Service, data: FormData): Built {
  const name = text(data, "name");
  const need = (...names: string[]): Record<string, string> => {
    const missing: Record<string, string> = {};
    for (const n of names) if (!text(data, n)) missing[n] = "Ce champ est requis.";
    return missing;
  };

  if (service === "github") {
    const missing = need("organization", "token");
    if (Object.keys(missing).length) return { missing };
    const organization = text(data, "organization");
    return {
      value: {
        service,
        name: name || `Organisation ${organization}`,
        organization,
        token: String(data.get("token") ?? "").trim(),
      },
    };
  }
  if (service === "aws") {
    const missing = need("accessKeyId", "secretAccessKey", "region");
    if (Object.keys(missing).length) return { missing };
    return {
      value: {
        service,
        name: name || SERVICE_NAME.aws,
        accessKeyId: text(data, "accessKeyId"),
        secretAccessKey: String(data.get("secretAccessKey") ?? "").trim(),
        region: text(data, "region"),
      },
    };
  }
  // webhook : le nom et les quatre champs du mapping sont facultatifs.
  const fieldMapping: Record<string, string> = {};
  for (const key of ["time", "severity", "ip", "message"]) {
    const value = text(data, key);
    if (value) fieldMapping[key] = value;
  }
  return {
    value: {
      service,
      name: name || "Webhook",
      ...(Object.keys(fieldMapping).length ? { fieldMapping } : {}),
    },
  };
}

// --- Champs de chaque service -----------------------------------------------------------------

function Fields({
  service,
  problems,
  permissions,
}: {
  service: Service;
  problems: Record<string, string>;
  permissions: ApiConnector["permissions"];
}) {
  const name = (
    <Input
      key={`${service}-name`}
      name="name"
      label="Nom (facultatif)"
      error={problems.name}
      placeholder={service === "github" ? "Organisation acme-corp" : SERVICE_NAME[service]}
      autoComplete="off"
      maxLength={100}
    />
  );

  if (service === "github") {
    return (
      <>
        <Input
          key="github-org"
          name="organization"
          data-autofocus=""
          label="Organisation"
          error={problems.organization}
          placeholder="acme-corp"
          autoComplete="off"
          spellCheck={false}
          maxLength={39}
          mono
        />
        <Input
          key="github-token"
          name="token"
          label="Jeton d'accès"
          hint="Jeton à granularité fine, en lecture seule. Il n'est jamais réaffiché."
          error={problems.token}
          placeholder="github_pat_11ABCDEFG0…"
          type="password"
          autoComplete="off"
          spellCheck={false}
          maxLength={300}
          mono
        />
        <PermissionList permissions={permissions} />
        {name}
        <p className="text-body-sm text-fg-secondary">
          ClearSOC ignore les proxys d&apos;entreprise définis dans l&apos;environnement : l&apos;accès
          à GitHub doit être direct.
        </p>
      </>
    );
  }

  if (service === "aws") {
    return (
      <>
        <Input
          key="aws-key"
          name="accessKeyId"
          data-autofocus=""
          label="Identifiant de clé d'accès"
          error={problems.accessKeyId}
          placeholder="AKIAIOSFODNN7EXAMPLE"
          autoComplete="off"
          spellCheck={false}
          maxLength={128}
          mono
        />
        <Input
          key="aws-secret"
          name="secretAccessKey"
          label="Clé d'accès secrète"
          hint="Utilisateur IAM dédié, en lecture seule. Nous ne demandons jamais de droits d'écriture."
          error={problems.secretAccessKey}
          type="password"
          autoComplete="off"
          spellCheck={false}
          maxLength={128}
          mono
        />
        <Select
          key="aws-region"
          name="region"
          label="Région"
          error={problems.region}
          defaultValue="eu-west-3"
          mono
        >
          {AWS_REGIONS.map((region) => (
            <option key={region} value={region}>
              {region}
            </option>
          ))}
        </Select>
        <PermissionList permissions={permissions} />
        {name}
        <p className="text-body-sm text-fg-secondary">
          Politique IAM minimale : <span className="font-mono">docs/aws-iam-policy.json</span> (dépôt
          ClearSOC). ClearSOC ignore les proxys d&apos;entreprise de l&apos;environnement.
        </p>
      </>
    );
  }

  return (
    <>
      <Input
        key="webhook-name"
        name="name"
        data-autofocus=""
        label="Nom"
        error={problems.name}
        placeholder="Webhook"
        autoComplete="off"
        maxLength={100}
      />
      <p className="text-body-sm text-fg-secondary">
        Mapping facultatif : indiquez où trouver chaque valeur dans votre JSON, en notation pointée
        (ex. <span className="font-mono">event.created_at</span>).
      </p>
      {(
        [
          ["time", "Horodatage", "event.created_at"],
          ["severity", "Sévérité", "event.level"],
          ["ip", "Adresse IP", "client.ip"],
          ["message", "Message", "event.message"],
        ] as const
      ).map(([key, label, placeholder]) => (
        <Input
          key={`webhook-${key}`}
          name={key}
          label={label}
          error={problems[key]}
          placeholder={placeholder}
          autoComplete="off"
          spellCheck={false}
          maxLength={256}
          mono
        />
      ))}
    </>
  );
}

function PermissionList({ permissions }: { permissions: ApiConnector["permissions"] }) {
  if (permissions.length === 0) return null;
  return (
    <details className="rounded-control bg-bg-well px-3 py-2 text-body-sm">
      <summary className="cursor-pointer text-fg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50">
        Permissions demandées ({permissions.length})
      </summary>
      <ul className="mt-2 flex flex-col gap-2">
        {permissions.map((permission) => (
          <li key={permission.name} className="flex flex-col">
            <span className="font-mono text-fg">{permission.name}</span>
            <span className="text-fg-secondary">{permission.reason}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}
