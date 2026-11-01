"use client";

import { useState } from "react";
import { Plus } from "lucide-react";
import { EntranceProvider } from "@/components/EntranceProvider";
import { Button } from "@/components/atoms/Button";
import { SourceCard, type Source } from "@/components/molecules/SourceCard";
import { AddSourceModal } from "./AddSourceModal";

export function SourcesPage({ initialSources }: { initialSources: Source[] }) {
  return (
    <EntranceProvider pageKey="sources">
      <SourcesContent initialSources={initialSources} />
    </EntranceProvider>
  );
}

function SourcesContent({ initialSources }: { initialSources: Source[] }) {
  // État local (démo) : l'ajout d'une source n'est pas persisté.
  const [sources, setSources] = useState(initialSources);
  const [modalOpen, setModalOpen] = useState(false);
  const initialIds = new Set(initialSources.map((s) => s.id));

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <header className="flex items-center justify-between gap-4">
        <h1 className="text-title font-semibold text-fg sm:text-heading">Sources</h1>
        <Button icon={<Plus />} onClick={() => setModalOpen(true)}>
          Ajouter une source
        </Button>
      </header>

      <ul className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {sources.map((source, i) => (
          <li key={source.id} className="flex flex-col [&>article]:flex-1">
            {/* Une source ajoutée apparaît tout de suite (fondu, sans délai de stagger). */}
            <SourceCard
              source={source}
              index={initialIds.has(source.id) ? i : 0}
              enter={initialIds.has(source.id) ? undefined : true}
            />
          </li>
        ))}
      </ul>

      {modalOpen ? (
        <AddSourceModal
          onClose={() => setModalOpen(false)}
          onAdd={(source) => setSources((prev) => [...prev, source])}
        />
      ) : null}
    </div>
  );
}
