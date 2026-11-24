"use client";

import { useState, type FormEvent } from "react";
import { FormError } from "@/components/auth/FormError";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { api } from "@/lib/api/browser";
import { toSource } from "@/lib/adapters";
import type { ApiSourceCredentialsReplaced } from "@/lib/types";
import type { Source } from "@/lib/view-types";
import { ModalShell } from "./ModalShell";
import { problemsFrom, type FormProblems } from "./problems";

interface ReplaceCredentialsModalProps {
  source: Source;
  onClose: () => void;
  onReplaced: (source: Source) => void;
}

const NO_PROBLEMS: FormProblems = { fields: {} };

/**
 * Remplacement des identifiants d'une source GitHub (`{token}`) ou AWS (`{accessKeyId,
 * secretAccessKey}`) : `PUT /sources/{id}/credentials`. Les anciens sont écrasés, la source
 * repasse en synchronisation, et rien n'est jamais réaffiché ni conservé par le front.
 */
export function ReplaceCredentialsModal({ source, onClose, onReplaced }: ReplaceCredentialsModalProps) {
  const [problems, setProblems] = useState<FormProblems>(NO_PROBLEMS);
  const [pending, setPending] = useState(false);
  const aws = source.service === "aws";

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const data = new FormData(event.currentTarget);
    const value = (key: string) => String(data.get(key) ?? "").trim();

    const body = aws
      ? { accessKeyId: value("accessKeyId"), secretAccessKey: value("secretAccessKey") }
      : { token: value("token") };
    const missing: Record<string, string> = {};
    for (const [key, v] of Object.entries(body)) if (!v) missing[key] = "Ce champ est requis.";
    if (Object.keys(missing).length) {
      setProblems({ fields: missing });
      return;
    }

    setProblems(NO_PROBLEMS);
    setPending(true);
    try {
      const result = await api.put<ApiSourceCredentialsReplaced>(
        `/sources/${source.id}/credentials`,
        body,
      );
      onReplaced(toSource(result.source));
      onClose();
    } catch (error) {
      setProblems(problemsFrom(error, "Les identifiants n'ont pas pu être remplacés."));
      setPending(false);
    }
  }

  return (
    <ModalShell
      title="Remplacer les identifiants"
      description={`Nouveaux identifiants pour « ${source.name} ».`}
      onClose={onClose}
    >
      <form onSubmit={onSubmit} noValidate className="mt-6 flex flex-col gap-4" aria-describedby="replace-error">
        {aws ? (
          <>
            <Input
              name="accessKeyId"
              data-autofocus=""
              label="Identifiant de clé d'accès"
              error={problems.fields.accessKeyId}
              placeholder="AKIAIOSFODNN7EXAMPLE"
              autoComplete="off"
              spellCheck={false}
              maxLength={128}
              mono
            />
            <Input
              name="secretAccessKey"
              label="Clé d'accès secrète"
              error={problems.fields.secretAccessKey}
              type="password"
              autoComplete="off"
              spellCheck={false}
              maxLength={128}
              mono
            />
          </>
        ) : (
          <Input
            name="token"
            data-autofocus=""
            label="Jeton d'accès"
            hint="Jeton à granularité fine, en lecture seule."
            error={problems.fields.token}
            placeholder="github_pat_11ABCDEFG0…"
            type="password"
            autoComplete="off"
            spellCheck={false}
            maxLength={300}
            mono
          />
        )}
        <p className="text-body-sm text-fg-secondary">
          Les anciens identifiants sont écrasés. Ils ne sont jamais réaffichés.
        </p>
        <FormError id="replace-error" message={problems.form ?? null} />
        <div className="mt-2 flex items-center justify-end gap-2">
          <Button variant="secondary" disabled={pending} onClick={onClose}>
            Annuler
          </Button>
          <Button type="submit" loading={pending}>
            Remplacer
          </Button>
        </div>
      </form>
    </ModalShell>
  );
}
