import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import nextConfig from "../../next.config.mjs";
import { proxy } from "@/proxy";

const ORIGIN = "http://localhost:3000";
const ACCESS = "__Host-clearsoc_access=a";
const CSRF = "__Host-clearsoc_csrf=c";

function request(path: string, cookie?: string) {
  return new NextRequest(new URL(path, ORIGIN), {
    headers: cookie ? { cookie } : {},
  });
}

async function rewriteRules() {
  const rewrites = await nextConfig.rewrites!();
  return Array.isArray(rewrites)
    ? rewrites
    : [...(rewrites.beforeFiles ?? []), ...(rewrites.afterFiles ?? []), ...(rewrites.fallback ?? [])];
}

function directives(csp: string): Map<string, string[]> {
  return new Map(
    csp
      .split(";")
      .map((d) => d.trim().split(/\s+/))
      .filter((parts) => parts[0])
      .map(([name, ...values]) => [name!, values]),
  );
}

describe("le webhook ne passe jamais par le front", () => {
  it.each([
    "/api/v1/ingest/webhook/0b5f6a3e-6c43-4a8f-9a0e-2f3f0f1c9b11",
    "/api/v1/ingest/webhook/",
    "/api/v1/ingest",
    "/api/v1//ingest/webhook/x",
    "/api/v1/%69ngest/webhook/x",
    "/api/v1/INGEST/webhook/x",
    "/api/v1/auth/../ingest/webhook/x",
    "/api/v1/auth/%2e%2e/ingest/webhook/x",
    "/api//v1/ingest/webhook/x",
  ])("%s → 404", async (path) => {
    const response = await proxy(request(path, ACCESS));
    expect(response.status).toBe(404);
  });

  it("aucune réécriture ne mène au webhook", async () => {
    const list = await rewriteRules();
    expect(list.length).toBeGreaterThan(0);
    for (const rule of list) {
      expect(rule.source.startsWith("/api/v1/")).toBe(true);
      expect(rule.source).not.toMatch(/ingest/i);
      expect(rule.destination).not.toMatch(/ingest/i);
      // Liste blanche : aucun joker directement sous /api/v1.
      expect(rule.source).not.toMatch(/^\/api\/v1\/:/);
    }
  });

  it("les routes de l'API sont réécrites vers FastAPI, sur le même chemin", async () => {
    const list = await rewriteRules();
    const sources = list.map((r) => r.source);
    for (const prefix of ["auth", "me", "dashboard", "stream", "incidents", "sources", "attacks"]) {
      expect(sources).toContain(`/api/v1/${prefix}`);
      expect(sources).toContain(`/api/v1/${prefix}/:path*`);
    }
  });
});

describe("en-têtes de sécurité des pages", () => {
  it("CSP stricte : nonce, aucun script inline non signé, frame-ancestors 'none'", async () => {
    const response = await proxy(request("/", ACCESS));
    const csp = response.headers.get("Content-Security-Policy");
    expect(csp).toBeTruthy();
    const d = directives(csp!);
    const script = d.get("script-src")!;
    expect(script.some((v) => /^'nonce-[A-Za-z0-9+/=]{16,}'$/.test(v))).toBe(true);
    expect(script).not.toContain("'unsafe-inline'");
    expect(script).not.toContain("*");
    expect(script).not.toContain("data:");
    expect(d.get("frame-ancestors")).toEqual(["'none'"]);
    expect(d.get("object-src")).toEqual(["'none'"]);
    expect(d.get("base-uri")).toEqual(["'none'"]);
    expect(d.get("default-src")).toEqual(["'self'"]);
    expect(d.get("connect-src")?.every((v) => v === "'self'" || v.startsWith("ws"))).toBe(true);
    expect(d.get("form-action")).toEqual(["'self'"]);
  });

  it("un nonce neuf à chaque requête, transmis au rendu", async () => {
    const a = (await proxy(request("/", ACCESS))).headers.get("Content-Security-Policy");
    const b = (await proxy(request("/", ACCESS))).headers.get("Content-Security-Policy");
    expect(a).not.toBe(b);
  });

  it("en-têtes complémentaires sur toutes les routes", async () => {
    const headers = await nextConfig.headers!();
    const all = headers.find((h) => h.source === "/:path*");
    expect(all).toBeDefined();
    const map = new Map(all!.headers.map((h) => [h.key.toLowerCase(), h.value]));
    expect(map.get("x-content-type-options")).toBe("nosniff");
    expect(map.get("referrer-policy")).toBe("no-referrer");
    expect(map.get("x-frame-options")).toBe("DENY");
    expect(map.has("permissions-policy")).toBe(true);
    expect(nextConfig.poweredByHeader).toBe(false);
  });

  it("les redirections portent aussi la CSP", async () => {
    const response = await proxy(request("/incidents"));
    expect(response.headers.get("Content-Security-Policy")).toBeTruthy();
  });
});

describe("HTTPS : HSTS et upgrade-insecure-requests (CLEARSOC_HTTPS)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("désactivés par défaut : le front est servi en http local", async () => {
    vi.stubEnv("CLEARSOC_HTTPS", "");
    const response = await proxy(request("/", ACCESS));
    expect(response.headers.get("Strict-Transport-Security")).toBeNull();
    expect(directives(response.headers.get("Content-Security-Policy")!).has("upgrade-insecure-requests")).toBe(
      false,
    );
  });

  it.each(["0", "true", "yes", " 1"])("seul « 1 » les active (%j : non)", async (value) => {
    vi.stubEnv("CLEARSOC_HTTPS", value);
    const response = await proxy(request("/", ACCESS));
    expect(response.headers.get("Strict-Transport-Security")).toBeNull();
  });

  it("CLEARSOC_HTTPS=1 : HSTS sur toutes les réponses et CSP qui force https", async () => {
    vi.stubEnv("CLEARSOC_HTTPS", "1");
    for (const response of [
      await proxy(request("/", ACCESS)),
      await proxy(request("/incidents")),
      await proxy(request("/api/v1/me", ACCESS)),
      await proxy(request("/api/v1/ingest/webhook/x")),
    ]) {
      expect(response.headers.get("Strict-Transport-Security")).toBe("max-age=31536000; includeSubDomains");
    }
    const page = await proxy(request("/", ACCESS));
    expect(directives(page.headers.get("Content-Security-Policy")!).get("upgrade-insecure-requests")).toEqual([]);
  });
});

describe("accès aux pages", () => {
  it("sans session → /login, avec le chemin demandé", async () => {
    const response = await proxy(request("/incidents/inc-1000"));
    expect(response.status).toBe(307);
    const location = new URL(response.headers.get("location")!);
    expect(location.pathname).toBe("/login");
    expect(location.searchParams.get("next")).toBe("/incidents/inc-1000");
  });

  it("jeton d'accès expiré mais session ouverte (cookie CSRF) → reprise silencieuse", async () => {
    const response = await proxy(request("/sources", CSRF));
    const location = new URL(response.headers.get("location")!);
    expect(location.pathname).toBe("/resume");
    expect(location.searchParams.get("next")).toBe("/sources");
  });

  it.each(["/login", "/register", "/resume"])("%s reste accessible sans session", async (path) => {
    const response = await proxy(request(path));
    expect(response.headers.get("location")).toBeNull();
  });

  it("avec un jeton d'accès, la page est servie", async () => {
    const response = await proxy(request("/incidents", ACCESS));
    expect(response.headers.get("location")).toBeNull();
    expect(response.status).toBe(200);
  });
});
