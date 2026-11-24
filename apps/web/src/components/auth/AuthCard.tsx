"use client";

import { motion } from "framer-motion";
import type { ReactNode } from "react";
import { usePrefersReducedMotion } from "@/lib/use-prefers-reduced-motion";
import { fadeSlideUp, fadeSlideUpReduced } from "@/utils/motion";

interface AuthCardProps {
  title: string;
  description?: string;
  children: ReactNode;
  footer?: ReactNode;
}

/** Card des écrans d'authentification : titre, formulaire, lien secondaire. */
export function AuthCard({ title, description, children, footer }: AuthCardProps) {
  const reduced = usePrefersReducedMotion();
  return (
    <motion.section
      aria-labelledby="auth-title"
      {...(reduced ? fadeSlideUpReduced : fadeSlideUp)}
      className="flex flex-col gap-6 rounded-card border border-line bg-bg-elevated p-6"
    >
      <header className="flex flex-col gap-2">
        <h1 id="auth-title" className="text-title font-semibold text-fg">
          {title}
        </h1>
        {description ? <p className="text-body-sm text-fg-secondary">{description}</p> : null}
      </header>
      {children}
      {footer ? <footer className="text-body-sm text-fg-secondary">{footer}</footer> : null}
    </motion.section>
  );
}
