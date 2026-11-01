"use client";

import { useReducedMotion } from "framer-motion";
import { fadeSlideUpDelayed, fadeSlideUpDelayedReduced } from "@/utils/motion";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

/** Pages dont l'animation d'entrée a déjà été jouée depuis le chargement de l'app. */
const played = new Set<string>();

const EntranceContext = createContext(true);

/**
 * Les animations d'entrée (cards, sections, feed) ne jouent qu'au PREMIER montage d'une page
 * par chargement de l'app. Naviguer vers le Dashboard dix fois par jour ne doit pas rejouer
 * un défilé d'une seconde ; filtrer une liste ou ajouter une card non plus.
 *
 * Le contexte vaut `true` pendant le premier rendu (les composants montés à ce moment
 * s'animent), puis `false` : tout ce qui monte ensuite apparaît directement.
 */
export function EntranceProvider({ pageKey, children }: { pageKey: string; children: ReactNode }) {
  const [animate, setAnimate] = useState(() => !played.has(pageKey));

  useEffect(() => {
    played.add(pageKey);
    setAnimate(false);
  }, [pageKey]);

  return <EntranceContext.Provider value={animate}>{children}</EntranceContext.Provider>;
}

/** `true` si les composants qui montent maintenant doivent jouer leur animation d'entrée. */
export function useEntrance(): boolean {
  return useContext(EntranceContext);
}

/** Props d'animation pour une section de page (rang = ordre d'apparition) ; aucune si déjà jouée. */
export function useSectionEntrance() {
  const entrance = useEntrance();
  const reduced = useReducedMotion();
  return (order: number) =>
    entrance
      ? reduced
        ? fadeSlideUpDelayedReduced(order)
        : fadeSlideUpDelayed(order)
      : { initial: false as const };
}
