"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { GeoProjection } from "d3-geo";
import {
  activeAttackIds,
  buildArcs,
  createProjection,
  drawFrame,
  drawLandDots,
} from "@/lib/attack-map";
import type { Attack } from "@/lib/demo/attacks";

interface AttackCanvasProps {
  attacks: Attack[];
  highlightedId: string | null;
  /** Appelé quand l'ensemble des attaques en cours d'animation change (pour animer le panneau). */
  onActiveChange?: (ids: string[]) => void;
  /** Animation en pause : même rendu statique que prefers-reduced-motion. */
  paused?: boolean;
}

interface Scene {
  width: number;
  height: number;
  projection: GeoProjection;
}

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReduced(query.matches);
    const onChange = (e: MediaQueryListEvent) => setReduced(e.matches);
    query.addEventListener("change", onChange);
    return () => query.removeEventListener("change", onChange);
  }, []);
  return reduced;
}

/** Résolution du canvas : on plafonne à 2x, au-delà le coût ne se voit pas. */
const dpr = () => Math.min(window.devicePixelRatio || 1, 2);

function prepare(canvas: HTMLCanvasElement, width: number, height: number): CanvasRenderingContext2D | null {
  const ratio = dpr();
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;
  const ctx = canvas.getContext("2d");
  ctx?.setTransform(ratio, 0, 0, ratio, 0, 0);
  return ctx;
}

/**
 * Deux canvas superposés : le fond en points (dessiné une fois par taille) et les attaques
 * (redessinées à chaque frame par requestAnimationFrame). Purement décoratif pour les
 * lecteurs d'écran : l'information est dans le panneau latéral.
 */
export function AttackCanvas({ attacks, highlightedId, onActiveChange, paused = false }: AttackCanvasProps) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const dotsRef = useRef<HTMLCanvasElement>(null);
  const attacksRef = useRef<HTMLCanvasElement>(null);
  const [scene, setScene] = useState<Scene | null>(null);
  const prefersReduced = usePrefersReducedMotion();
  const reduced = prefersReduced || paused;

  // Valeurs lues par la boucle d'animation sans la relancer.
  const arcs = useMemo(() => (scene ? buildArcs(attacks, scene.projection) : []), [scene, attacks]);
  const live = useRef({ arcs, highlightedId, reduced });
  live.current = { arcs, highlightedId, reduced };
  const onActiveRef = useRef(onActiveChange);
  onActiveRef.current = onActiveChange;

  // Taille : suit le conteneur.
  useEffect(() => {
    const wrap = wrapRef.current;
    if (!wrap) return;
    const measure = () => {
      const width = Math.floor(wrap.clientWidth);
      const height = Math.floor(wrap.clientHeight);
      if (width < 50 || height < 50) return;
      setScene((prev) =>
        prev && prev.width === width && prev.height === height
          ? prev
          : { width, height, projection: createProjection(width, height) },
      );
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(wrap);
    return () => observer.disconnect();
  }, []);

  // Fond en points : une fois par taille.
  useEffect(() => {
    if (!scene || !dotsRef.current) return;
    const ctx = prepare(dotsRef.current, scene.width, scene.height);
    if (ctx) drawLandDots(ctx, scene.projection, scene.width, scene.height);
  }, [scene]);

  // Attaques : boucle rAF, ou un seul dessin statique en reduced motion.
  useEffect(() => {
    if (!scene || !attacksRef.current) return;
    const ctx = prepare(attacksRef.current, scene.width, scene.height);
    if (!ctx) return;
    const family = getComputedStyle(document.documentElement).getPropertyValue("--font-geist-mono").trim();
    const font = family ? `${family}, monospace` : "monospace";

    const render = (now: number) =>
      drawFrame(ctx, now, {
        width: scene.width,
        height: scene.height,
        font,
        ...live.current,
      });

    if (reduced) {
      render(0);
      onActiveRef.current?.([]);
      return;
    }

    // Le panneau n'est notifié que lorsque l'ensemble change (quelques fois par cycle).
    let lastKey = "";
    let frame = requestAnimationFrame(function tick(now) {
      render(now);
      const ids = activeAttackIds(now, live.current.arcs);
      const key = ids.join(",");
      if (key !== lastKey) {
        lastKey = key;
        onActiveRef.current?.(ids);
      }
      frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [scene, reduced]);

  // Reduced motion : pas de boucle, donc on redessine quand les données ou la mise en avant changent.
  useEffect(() => {
    if (!reduced || !scene || !attacksRef.current) return;
    const ctx = attacksRef.current.getContext("2d");
    if (!ctx) return;
    const family = getComputedStyle(document.documentElement).getPropertyValue("--font-geist-mono").trim();
    drawFrame(ctx, 0, {
      width: scene.width,
      height: scene.height,
      font: family ? `${family}, monospace` : "monospace",
      arcs,
      highlightedId,
      reduced,
    });
  }, [reduced, scene, arcs, highlightedId]);

  return (
    <div ref={wrapRef} aria-hidden="true" className="relative size-full overflow-hidden">
      <canvas ref={dotsRef} className="absolute left-0 top-0" />
      <canvas ref={attacksRef} className="absolute left-0 top-0" />
    </div>
  );
}
