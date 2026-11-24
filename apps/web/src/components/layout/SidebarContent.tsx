"use client";

import { useState } from "react";
import { LogOut } from "lucide-react";
import { api } from "@/lib/api/browser";
import { SidebarNav } from "./SidebarNav";
import { useUser } from "./UserContext";

/** Contenu commun à la sidebar desktop et au drawer mobile. */
export function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const user = useUser();
  const [leaving, setLeaving] = useState(false);

  async function logout() {
    if (leaving) return;
    setLeaving(true);
    try {
      await api.post("/auth/logout");
    } catch {
      // Session déjà perdue ou réseau coupé : on repart de toute façon vers la connexion.
    }
    // Navigation complète : plus aucun état de la session ne doit rester en mémoire.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    window.location.assign("/login");
  }

  return (
    <div className="flex h-full flex-col gap-6 py-5">
      <div className="px-6 text-subtitle font-semibold text-fg">ClearSOC</div>
      <SidebarNav onNavigate={onNavigate} />
      <div className="flex items-center gap-3 px-6">
        <span aria-hidden="true" className="size-8 shrink-0 rounded-full bg-avatar" />
        {/* Nom complet au survol (title) et en texte pour les lecteurs d'écran ; le bouton de
            déconnexion réduit la place : le nom se tronque, jamais sans moyen de le lire. */}
        <span
          title={user?.name ?? undefined}
          className="min-w-0 flex-1 truncate text-body-sm font-medium text-fg"
        >
          {user?.name ?? ""}
        </span>
        <button
          type="button"
          onClick={logout}
          disabled={leaving}
          aria-label="Se déconnecter"
          className="inline-flex size-8 shrink-0 items-center justify-center rounded-control text-fg-secondary transition-colors duration-micro ease-out hover:bg-white/[0.04] hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 disabled:cursor-not-allowed disabled:opacity-30"
        >
          <LogOut aria-hidden="true" className="size-4" />
        </button>
      </div>
    </div>
  );
}
