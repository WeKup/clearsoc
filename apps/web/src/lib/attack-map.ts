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

const DOT_COLOR = "rgba(255, 255, 255, 0.15)";
const DOT_STEP = 3; // px entre deux points
const DOT_RADIUS = 0.85;
/** Halo diffus derrière les continents, pour donner du volume. */
const LAND_GLOW = "rgba(255, 255, 255, 0.03)";
/** Latitude minimale affichée : on coupe l'Antarctique. */
const MIN_LAT = -58;
const MAX_LAT = 80;

/**
 * Une attaque dure CYCLE ms : tracé (DRAW), impact (RIPPLE), fondu, repos.
 * Chaque attaque est décalée de STAGGER : avec 5-6 attaques, il y a toujours du mouvement.
 */
const CYCLE = 5000;
const STAGGER = 800;
const DRAW = 2000;
const RIPPLE = 1600;
const FADE_START = 3000;
const FADE = 1000;

const TRAIL = 0.15; // part de l'arc couverte par la traînée de la comète
const TRAVELLER_RADIUS = 4;
const ORIGIN_RIPPLE_MAX = 12;
const ORIGIN_RIPPLE_PERIOD = 1600;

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

  // Halo : la silhouette des terres, une fois nette et une fois floutée (3 % de blanc).
  ctx.save();
  ctx.fillStyle = LAND_GLOW;
  ctx.beginPath();
  geoPath(projection, ctx)(LAND);
  ctx.fill();
  ctx.filter = "blur(14px)";
  ctx.beginPath();
  geoPath(projection, ctx)(LAND);
  ctx.fill();
  ctx.restore();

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

const clamp01 = (t: number) => Math.min(1, Math.max(0, t));
const easeInOut = (t: number) => 0.5 - 0.5 * Math.cos(Math.PI * clamp01(t));
const easeOut = (t: number) => 1 - Math.pow(1 - clamp01(t), 3);

/** Phase de l'attaque dans sa boucle, en ms depuis le début de son cycle. */
function localTime(now: number, index: number): number {
  return (((now - index * STAGGER) % CYCLE) + CYCLE) % CYCLE;
}

/** Ids des attaques en train de s'animer (tracé ou impact) : sert à animer le panneau. */
export function activeAttackIds(now: number, arcs: ArcGeometry[]): string[] {
  return arcs
    .filter((arc) => localTime(now, arc.index) < DRAW + RIPPLE)
    .map((arc) => arc.attack.id);
}

/* -------------------------------------------------------------------------- */
/* Dessin d'une frame                                                         */
/* -------------------------------------------------------------------------- */

export interface FrameState {
  width: number;
  height: number;
  arcs: ArcGeometry[];
  highlightedId: string | null;
  /** prefers-reduced-motion : lignes tracées d'un coup, pas de comète ni d'ondes. */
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

/** Arrivée : trois cercles concentriques qui s'élargissent l'un après l'autre + un flash. */
function impact(ctx: CanvasRenderingContext2D, arc: ArcGeometry, k: number, alpha: number): void {
  const [x, y] = arc.to;
  ctx.strokeStyle = arc.color;
  for (let ring = 0; ring < 3; ring++) {
    const kr = clamp01((k - ring * 0.16) / 0.68);
    if (kr <= 0 || kr >= 1) continue;
    ctx.globalAlpha = (1 - kr) * 0.9 * alpha;
    ctx.lineWidth = 2.25 - ring * 0.5;
    ctx.beginPath();
    ctx.arc(x, y, 5 + 30 * easeOut(kr), 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.globalAlpha = (1 - k) * alpha;
  ctx.fillStyle = arc.color;
  fillCircle(ctx, x, y, 6 * (1 - k) + 2);
}

/** Origine : un cercle qui s'agrandit et s'efface en boucle (rayon max 12 px). */
function originPulse(
  ctx: CanvasRenderingContext2D,
  arc: ArcGeometry,
  now: number,
  alpha: number,
): void {
  const phase = (now + arc.index * 400) % ORIGIN_RIPPLE_PERIOD;
  const k = phase / ORIGIN_RIPPLE_PERIOD;
  ctx.globalAlpha = (1 - k) * 0.75 * alpha;
  ctx.strokeStyle = arc.color;
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.arc(arc.from[0], arc.from[1], 3 + (ORIGIN_RIPPLE_MAX - 3) * easeOut(k), 0, Math.PI * 2);
  ctx.stroke();
}

/** Comète : une traînée qui s'épaissit vers la tête, un halo coloré, un cœur blanc. */
function drawComet(
  ctx: CanvasRenderingContext2D,
  arc: ArcGeometry,
  head: number,
  alpha: number,
): void {
  const segments = 16;
  const start = Math.max(0, head - TRAIL);
  ctx.save();
  ctx.strokeStyle = arc.color;
  ctx.lineCap = "round";
  for (let i = 0; i < segments; i++) {
    const t0 = i / segments;
    const [x0, y0] = pointAt(arc, start + (head - start) * t0);
    const [x1, y1] = pointAt(arc, start + (head - start) * ((i + 1) / segments));
    ctx.globalAlpha = alpha * t0 * t0;
    ctx.lineWidth = 2 + 2.5 * t0;
    ctx.beginPath();
    ctx.moveTo(x0, y0);
    ctx.lineTo(x1, y1);
    ctx.stroke();
  }

  const [x, y] = pointAt(arc, head);
  const halo = ctx.createRadialGradient(x, y, 0, x, y, TRAVELLER_RADIUS * 4);
  halo.addColorStop(0, arc.color);
  halo.addColorStop(1, "rgba(0, 0, 0, 0)");
  ctx.globalAlpha = 0.65 * alpha;
  ctx.fillStyle = halo;
  fillCircle(ctx, x, y, TRAVELLER_RADIUS * 4);

  ctx.globalAlpha = alpha;
  ctx.shadowColor = arc.color;
  ctx.shadowBlur = 18;
  ctx.fillStyle = "#fafafa";
  fillCircle(ctx, x, y, TRAVELLER_RADIUS);
  ctx.restore();
}

/** Étiquette de cible : 11 px sur fond noir à 60 %, padding 2 × 6, radius 4. */
function drawLabel(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number,
  alignRight: boolean,
): void {
  const padX = 6;
  const padY = 2;
  const w = ctx.measureText(text).width + padX * 2;
  const h = 11 + padY * 2 + 2;
  const left = alignRight ? x - w : x;
  ctx.globalAlpha = 1;
  ctx.fillStyle = "rgba(0, 0, 0, 0.6)";
  ctx.beginPath();
  if (typeof ctx.roundRect === "function") ctx.roundRect(left, y - h / 2, w, h, 4);
  else ctx.rect(left, y - h / 2, w, h);
  ctx.fill();
  ctx.fillStyle = "rgba(250, 250, 250, 0.75)";
  ctx.textAlign = "left";
  ctx.fillText(text, left + padX, y + 0.5);
}

export function drawFrame(ctx: CanvasRenderingContext2D, now: number, state: FrameState): void {
  const { width, height, arcs, highlightedId, reduced, font } = state;
  ctx.clearRect(0, 0, width, height);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  const dimOthers = highlightedId !== null;

  // Cibles : anneau discret, toujours visible.
  const targets = new Map<string, ArcGeometry>();
  for (const arc of arcs) {
    if (!targets.has(arc.attack.target.name)) targets.set(arc.attack.target.name, arc);
  }
  ctx.globalAlpha = 1;
  ctx.strokeStyle = "rgba(250, 250, 250, 0.4)";
  ctx.lineWidth = 1;
  for (const arc of targets.values()) {
    ctx.beginPath();
    ctx.arc(arc.to[0], arc.to[1], 4, 0, Math.PI * 2);
    ctx.stroke();
  }

  for (const arc of arcs) {
    const highlighted = arc.attack.id === highlightedId;
    const dim = dimOthers && !highlighted ? 0.2 : 1;
    const local = localTime(now, arc.index);

    let progress: number;
    let alpha: number;
    if (reduced || highlighted) {
      progress = 1;
      alpha = highlighted ? 1 : 0.7 * dim;
    } else {
      progress = local < DRAW ? easeInOut(local / DRAW) : 1;
      const fade = local < FADE_START ? 1 : Math.max(0, 1 - (local - FADE_START) / FADE);
      alpha = 0.9 * fade * dim;
    }
    const visible = alpha > 0.01;

    if (visible) {
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = arc.color;
      ctx.lineWidth = highlighted ? 3 : 2;
      strokeArc(ctx, arc, progress);
      ctx.fillStyle = arc.color;
      fillCircle(ctx, arc.from[0], arc.from[1], highlighted ? 4 : 3);
    }

    if (reduced) {
      // Statique : un anneau d'origine fixe, ni onde ni comète.
      if (visible) {
        ctx.globalAlpha = 0.4 * alpha;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(arc.from[0], arc.from[1], ORIGIN_RIPPLE_MAX / 2, 0, Math.PI * 2);
        ctx.stroke();
      }
      continue;
    }

    if (visible) originPulse(ctx, arc, now, highlighted ? 1 : dim);

    if (highlighted) {
      // Mise en avant : la comète boucle sur toute la ligne, l'impact se répète en continu.
      drawComet(ctx, arc, easeInOut((now % DRAW) / DRAW), 1);
      impact(ctx, arc, (now % RIPPLE) / RIPPLE, 1);
    } else if (local < DRAW) {
      drawComet(ctx, arc, progress, dim);
    } else if (local < DRAW + RIPPLE) {
      impact(ctx, arc, (local - DRAW) / RIPPLE, dim);
    }
  }

  // Étiquettes des cibles par-dessus tout, pour rester lisibles.
  ctx.font = `11px ${font}`;
  ctx.textBaseline = "middle";
  for (const [name, arc] of targets) {
    const flip = arc.to[0] > width - 150;
    drawLabel(ctx, name, flip ? arc.to[0] - 10 : arc.to[0] + 10, arc.to[1], flip);
  }

  ctx.globalAlpha = 1;
}
