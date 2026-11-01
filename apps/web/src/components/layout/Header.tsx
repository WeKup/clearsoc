"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Bell, ChevronRight, Menu } from "lucide-react";
import { ALL_NAV_ITEMS, isActive } from "@/lib/nav";

interface HeaderProps {
  menuOpen: boolean;
  onOpenMenu: () => void;
  onOpenPalette: () => void;
}

const iconButton =
  "inline-flex size-9 items-center justify-center rounded-control text-fg-secondary transition-[color,background-color,transform] duration-micro ease-out active:scale-[0.98] hover:bg-white/[0.04] hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50";

/** Fond transparent, sans bordure : se fond dans le contenu. */
export function Header({ menuOpen, onOpenMenu, onOpenPalette }: HeaderProps) {
  const pathname = usePathname();
  const item = ALL_NAV_ITEMS.find((i) => isActive(pathname, i.href));
  // Sous-page (ex. /incidents/inc-4821) : la section devient un lien, la page courante un dernier maillon.
  const subPage = item && item.href !== "/" && pathname !== item.href ? pathname.slice(item.href.length + 1) : null;

  return (
    <header className="flex h-14 items-center justify-between gap-4 px-4 sm:px-6">
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={onOpenMenu}
          aria-label="Ouvrir le menu"
          aria-expanded={menuOpen}
          aria-controls="mobile-menu"
          aria-haspopup="dialog"
          className={`${iconButton} -ml-2 lg:hidden`}
        >
          <Menu aria-hidden="true" className="size-5" />
        </button>
        <nav aria-label="Fil d'Ariane" className="flex items-center gap-2 text-body-sm">
          <span className="text-fg-secondary">ClearSOC</span>
          {item ? (
            <>
              <ChevronRight aria-hidden="true" className="size-3.5 text-fg-muted" />
              {subPage ? (
                <>
                  <Link
                    href={item.href}
                    className="text-fg-secondary no-underline transition-colors duration-micro ease-out hover:text-fg hover:no-underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
                  >
                    {item.label}
                  </Link>
                  <ChevronRight aria-hidden="true" className="size-3.5 text-fg-muted" />
                  <span aria-current="page" className="font-mono font-medium text-fg">
                    {subPage}
                  </span>
                </>
              ) : (
                <span aria-current="page" className="font-medium text-fg">
                  {item.label}
                </span>
              )}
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
          className="hidden rounded-badge bg-white/[0.06] px-2 py-0.5 font-mono text-caption text-fg-secondary transition-colors duration-micro ease-out hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50 sm:inline-flex"
        >
          ⌘K
        </button>
        <button type="button" aria-label="Notifications" className={iconButton}>
          <Bell aria-hidden="true" className="size-4" />
        </button>
        <span aria-hidden="true" className="size-7 rounded-full bg-avatar" />
      </div>
    </header>
  );
}
