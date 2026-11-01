"use client";

import { useEffect, useRef } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { drawer, drawerReduced, overlayFade } from "@/utils/motion";
import { SidebarContent } from "./SidebarContent";

const FOCUSABLE = 'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])';

export const MOBILE_MENU_ID = "mobile-menu";

interface SidebarProps {
  mobileOpen: boolean;
  onMobileClose: () => void;
}

/** Desktop : fixe, 240px. Mobile : drawer avec backdrop flouté. */
export function Sidebar({ mobileOpen, onMobileClose }: SidebarProps) {
  const reduced = usePrefersReducedMotion();
  const panelRef = useRef<HTMLDivElement>(null);

  // Drawer modal : le focus entre dans le panneau, y reste (Tab / Maj+Tab bouclent) et
  // Escape ferme. Le retour du focus au bouton hamburger est géré par AppLayout.
  useEffect(() => {
    if (!mobileOpen) return;
    panelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onMobileClose();
        return;
      }
      if (e.key !== "Tab") return;
      const nodes = panelRef.current?.querySelectorAll<HTMLElement>(FOCUSABLE);
      if (!nodes?.length) return;
      const first = nodes[0]!;
      const last = nodes[nodes.length - 1]!;
      const active = document.activeElement;
      if (e.shiftKey && (active === first || active === panelRef.current)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && active === last) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
    };
  }, [mobileOpen, onMobileClose]);

  return (
    <>
      <aside aria-label="Barre latérale" className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-white/[0.04] bg-bg-elevated lg:block">
        <SidebarContent />
      </aside>

      <AnimatePresence>
        {mobileOpen ? (
          <div className="fixed inset-0 z-40 lg:hidden">
            <motion.div
              {...overlayFade}
              aria-hidden="true"
              onClick={onMobileClose}
              className="absolute inset-0 bg-black/50 backdrop-blur-overlay backdrop-saturate-180"
            />
            <motion.div
              {...(reduced ? drawerReduced : drawer)}
              ref={panelRef}
              id={MOBILE_MENU_ID}
              role="dialog"
              aria-modal="true"
              aria-label="Menu de navigation"
              tabIndex={-1}
              className="absolute inset-y-0 left-0 w-60 bg-bg-elevated focus:outline-none"
            >
              <SidebarContent onNavigate={onMobileClose} />
            </motion.div>
          </div>
        ) : null}
      </AnimatePresence>
    </>
  );
}
