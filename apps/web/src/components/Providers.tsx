"use client";

import { MotionConfig } from "framer-motion";
import type { ReactNode } from "react";

/**
 * reducedMotion="user" : si l'utilisateur a prefers-reduced-motion, Framer Motion
 * désactive les animations de transform (translate, scale) et garde les fades.
 */
export function Providers({ children }: { children: ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}
