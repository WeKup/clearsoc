"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { CommandPalette } from "./CommandPalette";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

/** Sidebar fixe 240px + contenu scrollable. Gère ⌘K / Ctrl+K globalement. */
export function AppLayout({ children }: { children: ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const closeMenu = useCallback(() => setMenuOpen(false), []);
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
      <Sidebar mobileOpen={menuOpen} onMobileClose={closeMenu} />
      <div className="flex min-h-screen flex-col lg:pl-60">
        <Header onOpenMenu={() => setMenuOpen(true)} onOpenPalette={() => setPaletteOpen(true)} />
        <main className="flex-1">{children}</main>
      </div>
      <CommandPalette open={paletteOpen} onClose={closePalette} />
    </>
  );
}
