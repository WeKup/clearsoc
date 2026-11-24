"use client";

import { useState } from "react";
import { KeyRound, Plus, RefreshCw } from "lucide-react";
import { Button } from "@/components/atoms/Button";
import { SourceCard } from "@/components/molecules/SourceCard";
import { api } from "@/lib/api/browser";
import { loadSources } from "@/lib/api/loaders";
import { sourceEvent, useLive } from "@/lib/realtime/live";
import type { ApiConnector } from "@/lib/types";
import type { Source } from "@/lib/view-types";
import { AddSourceModal } from "./AddSourceModal";
import { ReplaceCredentialsModal } from "./ReplaceCredentialsModal";
import { RotateSecretModal } from "./RotateSecretModal";

interface SourcesPageProps {
  initialSources: Source[];
  connectors: ApiConnector[];
  /** Origine publique de l'API, où le webhook est appelé. */
  webhookBaseUrl: string;
}

type Dialog =
  | { kind: "add" }
  | { kind: "replace"; source: Source }
  | { kind: "rotate"; source: Source }
  | null;

export function SourcesPage({ initialSources, connectors, webhookBaseUrl }: SourcesPageProps) {
  // Rechargées sur `source.updated` ; les ajouts et remplacements locaux s'appliquent aussitôt.
  const live = useLive(initialSources, () => loadSources(api.get), sourceEvent);
  const [sources, setSources] = useState(live);
  const [seen, setSeen] = useState(live);
  if (live !== seen) {
    setSeen(live);
    setSources(live);
  }
  const [dialog, setDialog] = useState<Dialog>(null);
  const initialIds = new Set(initialSources.map((s) => s.id));
  const close = () => setDialog(null);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <header className="flex items-center justify-between gap-4">
        <h1 className="text-title font-semibold text-fg sm:text-heading">Sources</h1>
        <Button icon={<Plus />} onClick={() => setDialog({ kind: "add" })}>
          Ajouter une source
        </Button>
      </header>

      {sources.length === 0 ? (
        <p className="py-12 text-center text-body-sm text-fg-secondary">
          Aucune source connectée. Ajoutez GitHub, AWS ou un webhook pour recevoir des alertes.
        </p>
      ) : (
        <ul className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          {sources.map((source, i) => (
            <li key={source.id} className="flex flex-col [&>article]:flex-1">
              {/* Une source ajoutée apparaît tout de suite (pas de délai de stagger). */}
              <SourceCard
                source={source}
                index={initialIds.has(source.id) ? i : 0}
                actions={<SourceActions source={source} onOpen={setDialog} />}
              />
            </li>
          ))}
        </ul>
      )}

      {dialog?.kind === "add" ? (
        <AddSourceModal
          connectors={connectors}
          webhookBaseUrl={webhookBaseUrl}
          onClose={close}
          onAdd={(source) => setSources((prev) => [...prev.filter((s) => s.id !== source.id), source])}
        />
      ) : null}
      {dialog?.kind === "replace" ? (
        <ReplaceCredentialsModal
          source={dialog.source}
          onClose={close}
          onReplaced={(updated) => setSources((prev) => prev.map((s) => (s.id === updated.id ? updated : s)))}
        />
      ) : null}
      {dialog?.kind === "rotate" ? (
        <RotateSecretModal source={dialog.source} webhookBaseUrl={webhookBaseUrl} onClose={close} />
      ) : null}
    </div>
  );
}

/**
 * Actions d'une carte, seulement quand elles servent : identifiants à remplacer d'une source
 * GitHub ou AWS en erreur ou hors ligne ; nouveau secret d'un webhook (le seul moyen de le
 * retrouver, puisqu'il n'est jamais réaffiché).
 */
function SourceActions({ source, onOpen }: { source: Source; onOpen: (dialog: Dialog) => void }) {
  if (source.service === "webhook") {
    if (source.demo) return null;
    return (
      <Button variant="secondary" size="sm" icon={<RefreshCw />} onClick={() => onOpen({ kind: "rotate", source })}>
        Nouveau secret
      </Button>
    );
  }
  if ((source.service === "github" || source.service === "aws") && (source.status === "error" || source.status === "offline")) {
    return (
      <Button variant="secondary" size="sm" icon={<KeyRound />} onClick={() => onOpen({ kind: "replace", source })}>
        Remplacer les identifiants
      </Button>
    );
  }
  return null;
}
