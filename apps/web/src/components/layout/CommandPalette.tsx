"use client";

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Activity, Cloud, CornerDownLeft, Plus, Search, Terminal, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";

interface PaletteItem {
  id: string;
  group: "Incidents" | "Sources" | "Actions";
  label: string;
  /** Donnée technique affichée en mono (CVE, IP, compte…). */
  detail?: string;
  href: string;
  icon: LucideIcon;
}

/* Données de démo : à remplacer par l'API quand elle existera. */
const ITEMS: PaletteItem[] = [
  { id: "inc-4821", group: "Incidents", label: "Clé d'accès AWS exposée dans un commit public", detail: "AKIA…EXAMPLE", href: "/incidents", icon: Activity },
  { id: "inc-4819", group: "Incidents", label: "Connexions SSH répétées depuis une IP inconnue", detail: "185.220.101.47", href: "/incidents", icon: Activity },
  { id: "inc-4815", group: "Incidents", label: "Dépendance vulnérable : lodash < 4.17.21", detail: "CVE-2021-23337", href: "/incidents", icon: Activity },
  { id: "src-aws", group: "Sources", label: "AWS Production", detail: "123456789012", href: "/sources", icon: Cloud },
  { id: "src-gcp", group: "Sources", label: "GCP Analytics", detail: "clearsoc-analytics-prod", href: "/sources", icon: Cloud },
  { id: "src-gh", group: "Sources", label: "GitHub Org acme-corp", detail: "acme-corp", href: "/sources", icon: Cloud },
  { id: "act-source", group: "Actions", label: "Connecter une source", href: "/sources", icon: Plus },
  { id: "act-incidents", group: "Actions", label: "Voir tous les incidents", href: "/incidents", icon: Activity },
  { id: "act-terminal", group: "Actions", label: "Ouvrir le terminal", href: "/terminal", icon: Terminal },
];

const GROUPS = ["Incidents", "Sources", "Actions"] as const;

const normalize = (s: string) =>
  s.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

/**
 * Instantané par design : aucune animation à l'ouverture ni à la fermeture.
 * Pattern ARIA combobox + listbox ; le focus reste dans l'input.
 */
export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const uid = useId();

  const results = useMemo(() => {
    const q = normalize(query.trim());
    const matches = q
      ? ITEMS.filter((i) => normalize(`${i.label} ${i.detail ?? ""}`).includes(q))
      : ITEMS;
    // Ordre d'affichage = ordre des groupes, pour que les flèches suivent ce que l'on voit.
    return GROUPS.flatMap((g) => matches.filter((i) => i.group === g));
  }, [query]);

  // À chaque ouverture, la recherche repart de zéro (ajustement pendant le rendu, pas d'effet).
  const [wasOpen, setWasOpen] = useState(open);
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) {
      setQuery("");
      setActive(0);
    }
  }

  useEffect(() => {
    if (!open) return;
    previousFocus.current = document.activeElement as HTMLElement | null;
    inputRef.current?.focus();
    return () => previousFocus.current?.focus();
  }, [open]);

  useEffect(() => {
    listRef.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  if (!open) return null;

  const select = (item: PaletteItem) => {
    onClose();
    router.push(item.href);
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        if (results.length) setActive((a) => (a + 1) % results.length);
        break;
      case "ArrowUp":
        e.preventDefault();
        if (results.length) setActive((a) => (a - 1 + results.length) % results.length);
        break;
      case "Enter": {
        e.preventDefault();
        const item = results[active];
        if (item) select(item);
        break;
      }
      case "Escape":
        e.preventDefault();
        onClose();
        break;
      case "Tab":
        e.preventDefault(); // le focus reste dans la palette
        break;
    }
  };

  const listId = `${uid}-list`;
  let index = -1;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[15vh]"
      onKeyDown={onKeyDown}
    >
      <div
        aria-hidden="true"
        onClick={onClose}
        className="absolute inset-0 bg-black/50 backdrop-blur-overlay backdrop-saturate-180"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Palette de commandes"
        className="relative w-full max-w-[640px] overflow-hidden rounded-card border border-line bg-bg-elevated"
      >
        <div className="flex items-center gap-3 border-b border-line px-4">
          <Search aria-hidden="true" className="size-4 shrink-0 text-fg-muted" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            role="combobox"
            aria-expanded="true"
            aria-autocomplete="list"
            aria-controls={listId}
            aria-activedescendant={results[active] ? `${uid}-${results[active].id}` : undefined}
            aria-label="Rechercher"
            autoComplete="off"
            spellCheck={false}
            placeholder="Rechercher..."
            className="h-12 w-full bg-transparent text-body text-fg placeholder:text-fg-secondary focus:outline-none"
          />
        </div>

        <div ref={listRef} id={listId} role="listbox" aria-label="Résultats" className="max-h-[360px] overflow-y-auto p-2">
          {results.length === 0 ? (
            <p role="status" className="px-3 py-8 text-center text-body-sm text-fg-secondary">
              Aucun résultat pour « {query} »
            </p>
          ) : (
            GROUPS.map((group) => {
              const items = results.filter((i) => i.group === group);
              if (!items.length) return null;
              return (
                <div key={group} role="group" aria-labelledby={`${uid}-g-${group}`} className="mb-1 last:mb-0">
                  <div id={`${uid}-g-${group}`} className="px-3 py-1.5 text-caption font-medium text-fg-secondary">
                    {group}
                  </div>
                  {items.map((item) => {
                    index += 1;
                    const i = index;
                    const Icon = item.icon;
                    const selected = i === active;
                    return (
                      <div
                        key={item.id}
                        id={`${uid}-${item.id}`}
                        role="option"
                        aria-selected={selected}
                        data-index={i}
                        onMouseMove={() => setActive(i)}
                        onClick={() => select(item)}
                        className={cn(
                          "flex cursor-pointer items-center gap-3 rounded-control px-3 py-2 text-body-sm",
                          selected ? "bg-white/[0.04] text-fg" : "text-fg-secondary",
                        )}
                      >
                        <Icon aria-hidden="true" className="size-4 shrink-0" />
                        <span className="min-w-0 flex-1 truncate">{item.label}</span>
                        {item.detail ? (
                          <span className="shrink-0 font-mono text-caption text-fg-secondary">{item.detail}</span>
                        ) : null}
                        {selected ? (
                          <CornerDownLeft aria-hidden="true" className="size-3.5 shrink-0 text-fg-muted" />
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
