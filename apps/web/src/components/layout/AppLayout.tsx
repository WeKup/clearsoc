"use client";

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { CommandPalette } from "./CommandPalette";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

/** Sidebar fixe 240px + contenu scrollable. Gère ⌘K / Ctrl+K globalement. */
export function AppLayout({ children }: { children: ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  // Le drawer rend l'arrière-plan inerte : on mémorise l'élément qui l'a ouvert (le hamburger)
  // avant que le navigateur ne lui retire le focus, et on le lui rend à la fermeture.
  const menuOpener = useRef<HTMLElement | null>(null);
  const openMenu = useCallback(() => {
    menuOpener.current = document.activeElement as HTMLElement | null;
    setMenuOpen(true);
  }, []);
  const closeMenu = useCallback(() => {
    setMenuOpen(false);
    requestAnimationFrame(() => menuOpener.current?.focus());
  }, []);
  const closePalette = useCallback(() => setPaletteOpen(false), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <>
      <a
        href="#main"
        className="fixed left-4 top-4 z-[60] -translate-y-24 rounded-control bg-btn-primary px-3 py-2 text-body-sm font-medium text-bg focus:translate-y-0 focus:outline-none focus:ring-2 focus:ring-fg/50 focus:ring-offset-2 focus:ring-offset-bg"
      >
        Aller au contenu
      </a>
      <Sidebar mobileOpen={menuOpen} onMobileClose={closeMenu} />
      {/* Sous le drawer ouvert, le reste de la page est inerte (ni Tab, ni lecteur d'écran). */}
      <div
        className="flex min-h-screen flex-col lg:pl-60"
        {...(menuOpen ? ({ inert: "" } as object) : {})}
      >
        <Header
          menuOpen={menuOpen}
          onOpenMenu={openMenu}
          onOpenPalette={() => setPaletteOpen(true)}
        />
        <main id="main" tabIndex={-1} className="flex-1 focus:outline-none">
          {children}
        </main>
      </div>
      <CommandPalette open={paletteOpen} onClose={closePalette} />
    </>
  );
}
