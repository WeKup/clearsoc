import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

/**
 * Règles de structure du front, vérifiées sur le code source (et non par convention) :
 * aucun HTML injecté, aucun jeton dans le stockage du navigateur, un seul point d'accès à
 * l'API et au cookie CSRF.
 */

const ROOT = join(__dirname, "..");
const SRC = join(ROOT, "src");

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return files(path);
    return /\.(ts|tsx|mjs|js)$/.test(name) ? [path] : [];
  });
}

const rel = (path: string) => relative(ROOT, path).split(sep).join("/");

/** Code sans commentaires (les commentaires de `types.ts` citent les routes de l'API). */
function stripComments(code: string): string {
  return code.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

const SOURCES = files(SRC).map((path) => {
  const raw = readFileSync(path, "utf8");
  return { path: rel(path), code: raw, codeOnly: stripComments(raw) };
});

/** Fichiers (relatifs à apps/web) dont le code contient le motif. */
function offenders(
  pattern: RegExp,
  sources: Array<{ path: string; code: string; codeOnly?: string }> = SOURCES,
  { comments = true } = {},
): string[] {
  return sources
    .filter((f) => pattern.test(comments ? f.code : (f.codeOnly ?? f.code)))
    .map((f) => f.path);
}

const FORBIDDEN: Array<[string, RegExp]> = [
  ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
  ["innerHTML / outerHTML", /\.(inner|outer)HTML\b/],
  ["insertAdjacentHTML", /insertAdjacentHTML/],
  ["document.write", /document\.write/],
  ["eval", /\beval\s*\(/],
  ["new Function", /new\s+Function\s*\(/],
  ["localStorage", /\blocalStorage\b/],
  ["sessionStorage", /\bsessionStorage\b/],
  ["indexedDB", /\bindexedDB\b/],
  ["srcDoc", /\bsrcDoc\b/],
];

describe("aucun HTML venu des données, aucun stockage de jeton", () => {
  it("le parcours voit bien les sources", () => {
    expect(SOURCES.length).toBeGreaterThan(40);
    expect(SOURCES.some((f) => f.path === "src/components/molecules/IncidentCard.tsx")).toBe(true);
  });

  it.each(FORBIDDEN)("%s est interdit dans src/", (_label, pattern) => {
    expect(offenders(pattern)).toEqual([]);
  });

  it("témoin : le motif détecte un usage", () => {
    const sample = [{ path: "x.tsx", code: "<div dangerouslySetInnerHTML={{ __html: t }} />" }];
    expect(offenders(/dangerouslySetInnerHTML/, sample)).toEqual(["x.tsx"]);
  });

  it("aucune bibliothèque de rendu Markdown ou HTML", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    const banned = /^(marked|markdown-it|react-markdown|remark.*|rehype.*|showdown|html-react-parser|react-html-parser|dompurify|sanitize-html|micromark|mdx.*|@mdx-js\/.*)$/;
    expect(Object.keys(pkg.dependencies).filter((d) => banned.test(d))).toEqual([]);
  });
});

describe("un seul point d'accès", () => {
  it("document.cookie n'est lu que par lib/api/csrf.ts", () => {
    expect(offenders(/document\.cookie/)).toEqual(["src/lib/api/csrf.ts"]);
  });

  it("aucun cookie n'est écrit par le front", () => {
    expect(offenders(/document\.cookie\s*=/)).toEqual([]);
    expect(offenders(/cookies\(\)\s*\.\s*(set|delete)\(/)).toEqual([]);
  });

  it("/api/v1 n'apparaît que dans lib/api/ et le proxy", () => {
    const allowed = /^src\/(lib\/api\/|proxy\.ts$)/;
    expect(offenders(/\/api\/v1/, SOURCES, { comments: false }).filter((p) => !allowed.test(p))).toEqual(
      [],
    );
  });

  it("fetch n'est appelé que depuis lib/api/", () => {
    const calls = offenders(/\bfetch\s*\(/).filter((p) => !p.startsWith("src/lib/api/"));
    expect(calls).toEqual([]);
  });

  it("EventSource n'est ouvert que par le fournisseur temps réel", () => {
    expect(offenders(/new\s+EventSource\s*\(/, SOURCES, { comments: false })).toEqual([
      "src/lib/realtime/live.tsx",
    ]);
  });

  it("la route du webhook n'est jamais appelée par le front", () => {
    // `ingestPath` (contrat) sert à afficher l'URL du webhook à l'utilisateur, pas à l'appeler.
    const calls = offenders(/["'`][^"'`]*\/ingest/i, SOURCES, { comments: false });
    expect(calls.filter((p) => p !== "src/proxy.ts")).toEqual([]);
  });
});

describe("règle de lint", () => {
  it("ESLint refuse dangerouslySetInnerHTML", async () => {
    const eslint = new ESLint({ cwd: ROOT });
    const [result] = await eslint.lintText(
      `export function X({ t }: { t: string }) { return <div dangerouslySetInnerHTML={{ __html: t }} />; }\n`,
      { filePath: join(SRC, "components", "Lint.tsx") },
    );
    const rules = result!.messages.filter((m) => m.severity === 2).map((m) => m.ruleId);
    expect(rules).toContain("react/no-danger");
 }, 60_000);

  it("ESLint refuse localStorage et sessionStorage", async () => {
    const eslint = new ESLint({ cwd: ROOT });
    const [result] = await eslint.lintText(
      `export const a = localStorage.getItem("t");\nexport const b = window.sessionStorage;\n`,
      { filePath: join(SRC, "lib", "Lint.ts") },
    );
    expect(result!.messages.filter((m) => m.severity === 2)).toHaveLength(2);
 }, 60_000);
});
