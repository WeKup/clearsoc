/**
 * Valeurs hostiles, telles qu'un dépôt GitHub, un finding AWS ou un webhook pourraient les
 * faire remonter jusqu'à l'API (titres, noms de dépôt, messages, notices).
 */
export const HOSTILE = {
  script: `<script>globalThis.__xss = 1</script>`,
  img: `<img src=x onerror="globalThis.__xss = 1">`,
  svg: `"><svg onload=alert(1)>`,
  js: `javascript:alert(1)`,
  anchor: `<a href="javascript:alert(1)">clic</a>`,
  markdown: `**gras** [lien](javascript:alert(1)) <b>html</b>`,
  template: "{{constructor.constructor('alert(1)')()}}",
} as const;

export const HOSTILE_VALUES = Object.values(HOSTILE);

/** Une valeur hostile différente par champ, pour savoir lequel fuit. */
export const hostile = (i: number) => HOSTILE_VALUES[i % HOSTILE_VALUES.length]!;

/**
 * Le HTML rendu ne contient aucun élément ou attribut actif venu des données : seul le
 * texte échappé doit apparaître.
 */
export function assertInert(html: string, expectFn: (v: unknown) => { toBe: (x: unknown) => void }) {
  const problems: string[] = [];
  // Le contenu d'une valeur d'attribut (`value="&lt;img … onerror=…"`) est inerte : les
  // guillemets y sont échappés, rien ne peut en sortir. Les attributs `on*` ne se cherchent
  // donc que hors de ces valeurs.
  const outsideValues = html.replace(/="[^"]*"/g, '=""');
  if (/<script\b/i.test(html)) problems.push("<script>");
  if (/<img\b[^>]*\bsrc=["']?x/i.test(outsideValues)) problems.push("<img src=x>");
  if (/<svg\b[^>]*\bonload/i.test(outsideValues)) problems.push("<svg onload>");
  if (/<[a-z][^>]*\son[a-z]+\s*=/i.test(outsideValues)) problems.push("attribut on*");
  if (/<a\b[^>]*\bhref=["']?\s*javascript:/i.test(html)) problems.push("href javascript:");
  if (/<b>html<\/b>/i.test(html)) problems.push("HTML interprété");
  if (/<strong>gras<\/strong>/i.test(html)) problems.push("Markdown interprété");
  expectFn(problems.join(", ")).toBe("");
}
