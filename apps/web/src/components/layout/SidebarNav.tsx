"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/cn";
import { isActive, NAV_ITEMS, SETTINGS_ITEM, type NavItem } from "@/lib/nav";

function NavLink({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  const pathname = usePathname();
  const active = isActive(pathname, item.href);
  const Icon = item.icon;

  return (
    <Link
      href={item.href}
      onClick={onNavigate}
      aria-current={active ? "page" : undefined}
      className={cn(
        "relative flex items-center gap-3 rounded-control px-3 py-2 text-body-sm font-medium no-underline hover:no-underline",
        "transition-colors duration-micro ease-out",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50",
        active
          ? "bg-white/[0.04] text-fg"
          : "text-fg-inactive hover:bg-white/[0.02] hover:text-fg-hover",
      )}
    >
      {active ? (
        <span
          aria-hidden="true"
          className="absolute left-1 top-1/2 size-1 -translate-y-1/2 rounded-full bg-fg"
        />
      ) : null}
      <Icon aria-hidden="true" className="size-4 shrink-0" />
      <span className="flex-1">{item.label}</span>
      {item.soon ? <span className="text-caption font-normal text-fg-secondary">soon</span> : null}
    </Link>
  );
}

export function SidebarNav({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav aria-label="Navigation principale" className="flex flex-1 flex-col gap-1 px-3">
      {NAV_ITEMS.map((item) => (
        <NavLink key={item.href} item={item} onNavigate={onNavigate} />
      ))}
      <div role="separator" className="my-2 h-px bg-white/[0.04]" />
      <NavLink item={SETTINGS_ITEM} onNavigate={onNavigate} />
    </nav>
  );
}
