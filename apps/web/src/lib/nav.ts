import {
  Activity,
  Cloud,
  Globe,
  LayoutDashboard,
  Radar,
  Settings,
  Terminal,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
  /** Fonctionnalité pas encore livrée : badge "soon". */
  soon?: boolean;
  /** Pas encore de page dédiée : servie par le placeholder app/[section]. */
  placeholder?: boolean;
}

export const NAV_ITEMS: NavItem[] = [
  { label: "Dashboard", href: "/", icon: LayoutDashboard },
  { label: "Incidents", href: "/incidents", icon: Activity },
  { label: "Sources", href: "/sources", icon: Cloud },
  { label: "Map", href: "/map", icon: Globe },
  { label: "Veille", href: "/veille", icon: Radar, soon: true, placeholder: true },
  { label: "Terminal", href: "/terminal", icon: Terminal, soon: true, placeholder: true },
];

/** Séparé du reste par un filet. */
export const SETTINGS_ITEM: NavItem = {
  label: "Settings",
  href: "/settings",
  icon: Settings,
  placeholder: true,
};

export const ALL_NAV_ITEMS: NavItem[] = [...NAV_ITEMS, SETTINGS_ITEM];

export function isActive(pathname: string, href: string): boolean {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}
