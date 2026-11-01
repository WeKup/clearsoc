"use client";

import { usePathname } from "next/navigation";
import { Bell, Menu } from "lucide-react";
import { ALL_NAV_ITEMS, isActive } from "@/lib/nav";

interface HeaderProps {
  onOpenMenu: () => void;
  onOpenPalette: () => void;
}

const iconButton =
  "inline-flex size-9 items-center justify-center rounded-control text-fg-secondary transition-colors duration-micro ease-out hover:bg-white/[0.04] hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/30";

/** Fond transparent, sans bordure : se fond dans le contenu. */
export function Header({ onOpenMenu, onOpenPalette }: HeaderProps) {
  const pathname = usePathname();
  const section = ALL_NAV_ITEMS.find((i) => isActive(pathname, i.href))?.label;

  return (
    <header className="flex h-14 items-center justify-between gap-4 px-4 sm:px-6">
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={onOpenMenu}
          aria-label="Ouvrir le menu"
          className={`${iconButton} -ml-2 lg:hidden`}
        >
          <Menu aria-hidden="true" className="size-5" />
        </button>
        <nav aria-label="Fil d'Ariane" className="flex items-center gap-2 text-body-sm">
          <span className="text-fg-muted">ClearSOC</span>
          {section ? (
            <>
              <span aria-hidden="true" className="text-fg-muted">
                /
              </span>
              <span aria-current="page" className="font-medium text-fg">
                {section}
              </span>
            </>
          ) : null}
        </nav>
      </div>

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={onOpenPalette}
          aria-label="Ouvrir la palette de commandes"
          aria-keyshortcuts="Meta+K Control+K"
          className="hidden rounded-badge bg-bg-subtle px-2 py-0.5 font-mono text-caption text-fg-muted transition-colors duration-micro ease-out hover:text-fg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/30 sm:inline-flex"
        >
          ⌘K
        </button>
        <button type="button" aria-label="Notifications" className={iconButton}>
          <Bell aria-hidden="true" className="size-4" />
        </button>
        <span aria-hidden="true" className="size-7 rounded-full bg-[#222]" />
      </div>
    </header>
  );
}
