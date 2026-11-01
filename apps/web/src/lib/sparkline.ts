/**
 * Tracé décoratif pour le fond des MetricCards. AUCUNE donnée réelle.
 * Déterministe (graine = texte) : identique côté serveur et client,
 * donc pas de mismatch d'hydratation, et stable d'un rendu à l'autre.
 */

function hash(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** mulberry32 : petit PRNG seedé. */
function prng(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Marche aléatoire bornée avec rappel vers le centre : ça donne des courbes
 * crédibles (montées, creux, rebonds) sans jamais coller aux bords.
 * Renvoie un path SVG (courbes de Bézier à tangentes horizontales) dans un viewBox 100×40.
 */
export function sparklinePath(seed: string, points = 6): string {
  const rand = prng(hash(seed));
  const width = 100;
  const min = 8;
  const max = 32;
  const mid = (min + max) / 2;

  const ys: number[] = [];
  let y = mid + (rand() - 0.5) * 12;
  for (let i = 0; i < points; i++) {
    ys.push(y);
    const step = (rand() - 0.5) * 18; // variation
    const pull = (mid - y) * 0.25; // rappel vers le centre
    y = Math.min(max, Math.max(min, y + step + pull));
  }

  const dx = width / (points - 1);
  const fmt = (n: number) => n.toFixed(1);
  let d = `M 0 ${fmt(ys[0] ?? mid)}`;
  for (let i = 1; i < ys.length; i++) {
    const x0 = (i - 1) * dx;
    const x1 = i * dx;
    const y0 = ys[i - 1] ?? mid;
    const y1 = ys[i] ?? mid;
    d += ` C ${fmt(x0 + dx / 2)} ${fmt(y0)}, ${fmt(x1 - dx / 2)} ${fmt(y1)}, ${fmt(x1)} ${fmt(y1)}`;
  }
  return d;
}
