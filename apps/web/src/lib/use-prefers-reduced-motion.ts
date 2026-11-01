import { useSyncExternalStore } from "react";

const QUERY = "(prefers-reduced-motion: reduce)";

function subscribe(onChange: () => void) {
  const media = window.matchMedia(QUERY);
  media.addEventListener("change", onChange);
  return () => media.removeEventListener("change", onChange);
}

const getSnapshot = () => window.matchMedia(QUERY).matches;
const getServerSnapshot = () => false;

/**
 * prefers-reduced-motion, sans écart d'hydratation.
 *
 * Le serveur ne connaît pas la préférence : il rend la version animée, et l'hydratation
 * la reprend telle quelle (même snapshot). La vraie préférence est appliquée juste
 * après, puis suivie en direct. `useReducedMotion()` de Framer Motion vaut `null` au
 * serveur et la préférence au premier rendu client : le HTML ne correspond pas.
 */
export function usePrefersReducedMotion(): boolean {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}
