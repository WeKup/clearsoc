"use client";

import { useEffect, useRef } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { drawer, drawerReduced, overlayFade } from "@/utils/motion";
import { SidebarContent } from "./SidebarContent";

interface SidebarProps {
  mobileOpen: boolean;
  onMobileClose: () => void;
}

/** Desktop : fixe, 240px. Mobile : drawer avec backdrop flouté. */
export function Sidebar({ mobileOpen, onMobileClose }: SidebarProps) {
  const reduced = useReducedMotion();
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!mobileOpen) return;
    panelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onMobileClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen, onMobileClose]);

  return (
    <>
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-white/[0.04] bg-bg-elevated lg:block">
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
