import { geoNaturalEarth1, geoPath, type GeoProjection } from "d3-geo";
import { feature } from "topojson-client";
import type { Topology } from "topojson-specification";
import landTopology from "world-atlas/land-110m.json";
import type { Attack } from "@/lib/demo/attacks";
import { SEVERITY_HEX } from "@/lib/severity";

/**
 * Rendu canvas de la carte des attaques : fond en points + arcs animés.
 * Tout est piloté par requestAnimationFrame (pas de Framer Motion) : une seule
 * passe de dessin par frame, sans re-render React.
 */

/* -------------------------------------------------------------------------- */
/* Réglages visuels                                                           */
/* -------------------------------------------------------------------------- */

const DOT_COLOR = "rgba(255, 255, 255, 0.08)";
const DOT_STEP = 5; // px entre deux points
const DOT_RADIUS = 1.1;
/** Latitude minimale affichée : on coupe l'Antarctique. */
const MIN_LAT = -58;
const MAX_LAT = 80;

/** Une attaque dure CYCLE ms : tracé, impact, fondu, repos. Chaque attaque est décalée de STAGGER. */
const CYCLE = 8000;
const STAGGER = 1300;
const DRAW = 2600;
const RIPPLE = 1300;
const FADE_START = 3900;
const FADE = 1100;

/* -------------------------------------------------------------------------- */
/* Projection et points                                                       */
/* -------------------------------------------------------------------------- */

const topology = landTopology as unknown as Topology;
const LAND = feature(topology, topology.objects["land"]!);

export function createProjection(width: number, height: number): GeoProjection {
  const pad = 24;
  return geoNaturalEarth1().fitExtent(
    [
      [pad, pad],
      [width - pad, height - pad],
    ],
    {
      type: "MultiPoint",
      coordinates: [
        [-180, 0],
        [180, 0],
        [0, MAX_LAT],
        [0, MIN_LAT],
      ],
    },
  );
}

/**
 * Les continents en points : on rastérise la terre sur un canvas hors écran,
 * puis on échantillonne une grille décalée une rangée sur deux.
 */
export function drawLandDots(
  ctx: CanvasRenderingContext2D,
  projection: GeoProjection,
  width: number,
  height: number,
): void {
  const mask = document.createElement("canvas");
  mask.width = width;
  mask.height = height;
  const mctx = mask.getContext("2d", { willReadFrequently: true });
  if (!mctx) return;
  mctx.fillStyle = "#fff";
  mctx.beginPath();
  geoPath(projection, mctx)(LAND);
  mctx.fill();
  const pixels = mctx.getImageData(0, 0, width, height).data;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = DOT_COLOR;
  ctx.beginPath();
  for (let row = 0, y = DOT_STEP / 2; y < height; row++, y += DOT_STEP) {
    const shift = row % 2 ? DOT_STEP / 2 : 0;
    for (let x = DOT_STEP / 2 + shift; x < width; x += DOT_STEP) {
      const alpha = pixels[(Math.floor(y) * width + Math.floor(x)) * 4 + 3] ?? 0;
      if (alpha < 128) continue;
      const lat = projection.invert?.([x, y])?.[1];
      if (lat === undefined || lat < MIN_LAT) continue;
      ctx.moveTo(x + DOT_RADIUS, y);
      ctx.arc(x, y, DOT_RADIUS, 0, Math.PI * 2);
    }
  }
  ctx.fill();
}

/* -------------------------------------------------------------------------- */
/* Géométrie des attaques                                                     */
/* -------------------------------------------------------------------------- */

type Point = readonly [number, number];

export interface ArcGeometry {
  attack: Attack;
  from: Point;
  control: Point;
  to: Point;
  color: string;
  /** Rang d'apparition (décalage de la boucle). */
  index: number;
}

export function buildArcs(attacks: Attack[], projection: GeoProjection): ArcGeometry[] {
  const arcs: ArcGeometry[] = [];
  attacks.forEach((attack, index) => {
    const from = projection([...attack.origin] as [number, number]);
    const to = projection([...attack.target.coords] as [number, number]);
    if (!from || !to) return;
    const distance = Math.hypot(to[0] - from[0], to[1] - from[1]);
    // Arc bombé vers le haut : le point de contrôle monte d'environ 28 % de la distance.
    const control: Point = [(from[0] + to[0]) / 2, (from[1] + to[1]) / 2 - distance * 0.28];
    arcs.push({ attack, from, control, to, color: SEVERITY_HEX[attack.severity], index });
  });
  return arcs;
}

function pointAt(arc: ArcGeometry, u: number): Point {
  const k = 1 - u;
  return [
    k * k * arc.from[0] + 2 * k * u * arc.control[0] + u * u * arc.to[0],
    k * k * arc.from[1] + 2 * k * u * arc.control[1] + u * u * arc.to[1],
  ];
}

const easeInOut = (t: number) => 0.5 - 0.5 * Math.cos(Math.PI * Math.min(1, Math.max(0, t)));
const easeOut = (t: number) => 1 - Math.pow(1 - Math.min(1, Math.max(0, t)), 3);

/* -------------------------------------------------------------------------- */
/* Dessin d'une frame                                                         */
/* -------------------------------------------------------------------------- */

export interface FrameState {
  width: number;
  height: number;
  arcs: ArcGeometry[];
  highlightedId: string | null;
  /** prefers-reduced-motion : lignes tracées d'un coup, pas de dot voyageur ni d'ondes. */
  reduced: boolean;
  font: string;
}

function strokeArc(ctx: CanvasRenderingContext2D, arc: ArcGeometry, progress: number): void {
  const steps = Math.max(8, Math.ceil(progress * 72));
  ctx.beginPath();
  ctx.moveTo(arc.from[0], arc.from[1]);
  for (let i = 1; i <= steps; i++) {
    const [x, y] = pointAt(arc, (progress * i) / steps);
    ctx.lineTo(x, y);
  }
  ctx.stroke();
}

function fillCircle(ctx: CanvasRenderingContext2D, x: number, y: number, r: number): void {
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.fill();
}

function ripple(
  ctx: CanvasRenderingContext2D,
  arc: ArcGeometry,
  k: number,
  alpha: number,
): void {
  // Onde qui s'élargit + petit flash au centre.
  ctx.globalAlpha = (1 - k) * 0.8 * alpha;
  ctx.lineWidth = 1.25;
  ctx.strokeStyle = arc.color;
  ctx.beginPath();
  ctx.arc(arc.to[0], arc.to[1], 4 + 18 * easeOut(k), 0, Math.PI * 2);
  ctx.stroke();
  ctx.globalAlpha = (1 - k) * alpha;
  ctx.fillStyle = arc.color;
  fillCircle(ctx, arc.to[0], arc.to[1], 3.5 * (1 - k) + 1.5);
}

export function drawFrame(ctx: CanvasRenderingContext2D, now: number, state: FrameState): void {
  const { width, height, arcs, highlightedId, reduced, font } = state;
  ctx.clearRect(0, 0, width, height);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";

  // Cibles : anneau discret + nom, toujours visibles.
  const seen = new Set<string>();
  ctx.font = `11px ${font}`;
  ctx.textBaseline = "middle";
  for (const arc of arcs) {
    const name = arc.attack.target.name;
    if (seen.has(name)) continue;
    seen.add(name);
    const [x, y] = arc.to;
    ctx.globalAlpha = 1;
    ctx.strokeStyle = "rgba(250, 250, 250, 0.35)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.stroke();
    ctx.fillStyle = "rgba(250, 250, 250, 0.5)";
    const flip = x > width - 110;
    ctx.textAlign = flip ? "right" : "left";
    ctx.fillText(name, flip ? x - 10 : x + 10, y);
  }

  const dimOthers = highlightedId !== null;

  for (const arc of arcs) {
    const highlighted = arc.attack.id === highlightedId;
    const dim = dimOthers && !highlighted ? 0.2 : 1;

    // Phase dans la boucle (ms depuis le début de ce cycle).
    const local = (((now - arc.index * STAGGER) % CYCLE) + CYCLE) % CYCLE;

    let progress: number;
    let alpha: number;
    if (reduced || highlighted) {
      progress = 1;
      alpha = highlighted ? 1 : 0.6 * dim;
    } else {
      progress = local < DRAW ? easeInOut(local / DRAW) : 1;
      const fade = local < FADE_START ? 1 : Math.max(0, 1 - (local - FADE_START) / FADE);
      alpha = 0.8 * fade * dim;
    }

    if (alpha > 0.01 && progress > 0) {
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = arc.color;
      ctx.lineWidth = highlighted ? 2.25 : 1.5;
      strokeArc(ctx, arc, progress);

      // Origine : un point plein tant que la ligne est visible.
      ctx.fillStyle = arc.color;
      fillCircle(ctx, arc.from[0], arc.from[1], highlighted ? 3.5 : 2.5);
    }

    if (reduced) continue;

    if (highlighted) {
      // Mise en avant : le dot boucle sur toute la ligne, l'onde pulse en continu.
      const [x, y] = pointAt(arc, easeInOut((now % DRAW) / DRAW));
      drawTraveller(ctx, arc.color, x, y, 1);
      ripple(ctx, arc, (now % 1400) / 1400, 1);
      continue;
    }

    if (local < DRAW) {
      const [x, y] = pointAt(arc, progress);
      drawTraveller(ctx, arc.color, x, y, dim);
    } else if (local < DRAW + RIPPLE) {
      ripple(ctx, arc, (local - DRAW) / RIPPLE, dim);
    }
  }

  ctx.globalAlpha = 1;
}

/** Le dot lumineux qui voyage en tête de ligne. */
function drawTraveller(
  ctx: CanvasRenderingContext2D,
  color: string,
  x: number,
  y: number,
  alpha: number,
): void {
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.shadowColor = color;
  ctx.shadowBlur = 14;
  ctx.fillStyle = "#fafafa";
  fillCircle(ctx, x, y, 2.75);
  ctx.restore();
}
