import { describe, expect, it, vi } from "vitest";
import { ApiRequestError, createApiClient } from "@/lib/api/client";
import { CSRF_COOKIE, readCsrfToken } from "@/lib/api/csrf";

type Call = { url: string; init: RequestInit };

function recorder(responses: Array<() => Response>) {
  const calls: Call[] = [];
  const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init: init ?? {} });
    const next = responses.shift();
    if (!next) throw new Error("réponse inattendue");
    return next();
  };
  return { fetch, calls };
}

const json = (status: number, body: unknown) => () =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const empty = (status: number) => () => new Response(null, { status });

function client(responses: Array<() => Response>, refreshOk = true) {
  const rec = recorder(responses);
  const refresh = vi.fn(async () => refreshOk);
  const onSessionLost = vi.fn();
  const api = createApiClient({ fetch: rec.fetch, refresh, csrf: () => "csrf-abc", onSessionLost });
  return { api, ...rec, refresh, onSessionLost };
}

describe("cookie CSRF", () => {
  it("lit __Host-clearsoc_csrf et rien d'autre", () => {
    expect(CSRF_COOKIE).toBe("__Host-clearsoc_csrf");
    expect(readCsrfToken("a=1; __Host-clearsoc_csrf=tok%2Den; b=2")).toBe("tok-en");
    expect(readCsrfToken("clearsoc_csrf=x; __Host-clearsoc_csrf_other=y")).toBeNull();
    expect(readCsrfToken("")).toBeNull();
  });
});

describe("requêtes", () => {
  it("même origine, préfixe /api/v1, cookies envoyés", async () => {
    const c = client([json(200, { id: "x" })]);
    await c.api.get("/me");
    expect(c.calls[0]!.url).toBe("/api/v1/me");
    expect(c.calls[0]!.init.credentials).toBe("same-origin");
  });

  it("aucun en-tête CSRF sur une lecture", async () => {
    const c = client([json(200, {})]);
    await c.api.get("/me");
    expect(new Headers(c.calls[0]!.init.headers).has("X-CSRF-Token")).toBe(false);
  });

  it.each(["POST", "PUT"] as const)("%s porte X-CSRF-Token et un corps JSON", async (method) => {
    const c = client([json(200, {})]);
    await (method === "POST"
      ? c.api.post("/incidents/inc-1000/acknowledge")
      : c.api.put("/me/notification-preferences", { email: true }));
    const headers = new Headers(c.calls[0]!.init.headers);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-abc");
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(c.calls[0]!.init.method).toBe(method);
  });

  it.each([
    "https://evil.example/api/v1/me",
    "//evil.example/me",
    "me",
    "/ingest/webhook/0f1e",
    "/../ingest/webhook/0f1e",
  ])("refuse le chemin %s", async (path) => {
    const c = client([]);
    await expect(c.api.get(path)).rejects.toThrow();
    expect(c.calls).toHaveLength(0);
  });

  it("204 renvoie undefined", async () => {
    const c = client([empty(204)]);
    await expect(c.api.post("/auth/logout")).resolves.toBeUndefined();
  });

  it("une erreur porte le statut et le code de l'API, jamais un message technique", async () => {
    const c = client([json(409, { error: "invalid_transition" })]);
    const err = await c.api.post("/incidents/inc-1000/resolve").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiRequestError);
    expect((err as ApiRequestError).status).toBe(409);
    expect((err as ApiRequestError).code).toBe("invalid_transition");
  });
});

describe("session expirée", () => {
  it("401 → refresh → requête rejouée une seule fois", async () => {
    const c = client([json(401, { error: "unauthorized" }), json(200, { ok: true })]);
    await expect(c.api.get("/me")).resolves.toEqual({ ok: true });
    expect(c.refresh).toHaveBeenCalledTimes(1);
    expect(c.calls).toHaveLength(2);
  });

  it("refresh refusé → retour à la connexion", async () => {
    const c = client([json(401, { error: "unauthorized" })], false);
    await expect(c.api.get("/me")).rejects.toBeInstanceOf(ApiRequestError);
    expect(c.onSessionLost).toHaveBeenCalledTimes(1);
  });

  it("un second 401 après refresh ne boucle pas", async () => {
    const c = client([json(401, { error: "unauthorized" }), json(401, { error: "unauthorized" })]);
    await expect(c.api.get("/me")).rejects.toBeInstanceOf(ApiRequestError);
    expect(c.refresh).toHaveBeenCalledTimes(1);
    expect(c.onSessionLost).toHaveBeenCalledTimes(1);
  });

  it("les routes d'authentification ne déclenchent jamais de refresh", async () => {
    const c = client([json(401, { error: "invalid_credentials" })]);
    await expect(c.api.post("/auth/login", { email: "a@b.fr", password: "x" })).rejects.toThrow();
    expect(c.refresh).not.toHaveBeenCalled();
    expect(c.onSessionLost).not.toHaveBeenCalled();
  });
});
