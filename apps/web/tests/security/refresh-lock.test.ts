import { afterEach, describe, expect, it } from "vitest";
import { createRefresher, type LockManagerLike } from "@/lib/api/refresh";

/**
 * Refresh sérialisé entre onglets (limite connue depuis la 2.8) : deux POST /auth/refresh
 * simultanés envoient le même jeton, le second est vu comme une réutilisation et l'API
 * révoque toute la famille. Le faux serveur reproduit exactement cette règle.
 */

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Faux `/auth/refresh` : rotation à chaque usage, réutilisation = famille révoquée. */
function fakeAuthServer() {
  const jar = { refresh: "r0" };
  const used = new Set<string>();
  const state = { revoked: false, calls: 0, rotation: 0, csrfSeen: [] as (string | null)[] };

  const fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    expect(String(input)).toBe("/api/v1/auth/refresh");
    expect(init?.method).toBe("POST");
    expect(init?.credentials).toBe("same-origin");
    state.calls += 1;
    state.csrfSeen.push(new Headers(init?.headers).get("X-CSRF-Token"));
    // Le navigateur lit le cookie au départ de la requête, l'API répond plus tard.
    const sent = jar.refresh;
    await delay(10);
    if (state.revoked || used.has(sent)) {
      state.revoked = true;
      return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
    }
    used.add(sent);
    state.rotation += 1;
    jar.refresh = `r${state.rotation}`;
    return new Response(null, { status: 204 });
  };
  return { fetch, state };
}

/** Web Locks partagé par les onglets (même origine) : file d'attente exclusive par nom. */
function sharedLocks(): LockManagerLike {
  const tails = new Map<string, Promise<unknown>>();
  return {
    request<T>(name: string, callback: () => Promise<T>): Promise<T> {
      const previous = tails.get(name) ?? Promise.resolve();
      const run = previous.then(callback, callback);
      tails.set(
        name,
        run.catch(() => undefined),
      );
      return run;
    },
  };
}

const channels: BroadcastChannel[] = [];
function channel(name: string): BroadcastChannel {
  const c = new BroadcastChannel(name);
  channels.push(c);
  return c;
}
afterEach(() => {
  for (const c of channels.splice(0)) c.close();
});

const csrf = () => "csrf-token-of-the-session";

describe("témoin : sans sérialisation", () => {
  it("deux refresh simultanés font tomber la session", async () => {
    const server = fakeAuthServer();
    const naive = () =>
      server.fetch("/api/v1/auth/refresh", { method: "POST", credentials: "same-origin" });
    const [a, b] = await Promise.all([naive(), naive()]);
    expect([a.status, b.status].sort()).toEqual([204, 401]);
    expect(server.state.revoked).toBe(true);
  });
});

describe("Web Locks : deux onglets", () => {
  it("rafraîchissent en même temps sans jamais révoquer la session", async () => {
    const server = fakeAuthServer();
    const locks = sharedLocks();
    const tabA = createRefresher({ fetch: server.fetch, locks, channel: null, csrf });
    const tabB = createRefresher({ fetch: server.fetch, locks, channel: null, csrf });

    const results = await Promise.all([tabA.refresh(), tabB.refresh(), tabA.refresh()]);
    expect(results).toEqual([true, true, true]);
    expect(server.state.revoked).toBe(false);
  });

  it("le second onglet profite du refresh du premier (pas de rotation inutile)", async () => {
    const server = fakeAuthServer();
    const locks = sharedLocks();
    const name = `refresh-test-${Math.random()}`;
    const tabA = createRefresher({ fetch: server.fetch, locks, channel: channel(name), csrf });
    const tabB = createRefresher({ fetch: server.fetch, locks, channel: channel(name), csrf });

    await Promise.all([tabA.refresh(), tabB.refresh()]);
    expect(server.state.revoked).toBe(false);
    expect(server.state.calls).toBe(1);
  });

  it("envoie le jeton CSRF de la session", async () => {
    const server = fakeAuthServer();
    const tab = createRefresher({ fetch: server.fetch, locks: sharedLocks(), channel: null, csrf });
    await tab.refresh();
    expect(server.state.csrfSeen).toEqual(["csrf-token-of-the-session"]);
  });

  it("dans un onglet, des 401 simultanés ne déclenchent qu'un refresh", async () => {
    const server = fakeAuthServer();
    const tab = createRefresher({ fetch: server.fetch, locks: sharedLocks(), channel: null, csrf });
    const results = await Promise.all(Array.from({ length: 5 }, () => tab.refresh()));
    expect(results.every(Boolean)).toBe(true);
    expect(server.state.calls).toBe(1);
  });

  it("une session perdue renvoie false (le client renvoie vers la connexion)", async () => {
    const server = fakeAuthServer();
    server.state.revoked = true;
    const tab = createRefresher({ fetch: server.fetch, locks: sharedLocks(), channel: null, csrf });
    expect(await tab.refresh()).toBe(false);
  });

  it("une panne réseau renvoie false sans lever", async () => {
    const failing = async (): Promise<Response> => {
      throw new TypeError("Failed to fetch");
    };
    const tab = createRefresher({ fetch: failing, locks: sharedLocks(), channel: null, csrf });
    expect(await tab.refresh()).toBe(false);
  });
});

describe("repli BroadcastChannel (sans Web Locks)", () => {
  it("deux onglets ne font qu'un refresh et la session reste valide", async () => {
    const server = fakeAuthServer();
    const name = `refresh-test-${Math.random()}`;
    const tabA = createRefresher({ fetch: server.fetch, locks: null, channel: channel(name), csrf });
    const tabB = createRefresher({ fetch: server.fetch, locks: null, channel: channel(name), csrf });

    const results = await Promise.all([tabA.refresh(), tabB.refresh()]);
    expect(results).toEqual([true, true]);
    expect(server.state.revoked).toBe(false);
    expect(server.state.calls).toBe(1);
  });

  it("trois onglets, refresh décalés : jamais de révocation", async () => {
    const server = fakeAuthServer();
    const name = `refresh-test-${Math.random()}`;
    const tabs = [0, 1, 2].map(() =>
      createRefresher({ fetch: server.fetch, locks: null, channel: channel(name), csrf }),
    );
    const results = await Promise.all(
      tabs.map(async (tab, i) => {
        await delay(i * 3);
        return tab.refresh();
      }),
    );
    expect(results).toEqual([true, true, true]);
    expect(server.state.revoked).toBe(false);
  });
});

describe("aucun jeton dans le stockage du navigateur", () => {
  it("le module de refresh ne touche ni localStorage ni sessionStorage", async () => {
    const touched: string[] = [];
    const trap = (label: string) =>
      new Proxy(
        {},
        {
          get(_target, prop) {
            touched.push(`${label}.${String(prop)}`);
            return undefined;
          },
        },
      );
    const g = globalThis as Record<string, unknown>;
    const saved = { localStorage: g.localStorage, sessionStorage: g.sessionStorage };
    g.localStorage = trap("localStorage");
    g.sessionStorage = trap("sessionStorage");
    try {
      const server = fakeAuthServer();
      const tab = createRefresher({ fetch: server.fetch, locks: sharedLocks(), channel: null, csrf });
      await tab.refresh();
    } finally {
      g.localStorage = saved.localStorage;
      g.sessionStorage = saved.sessionStorage;
    }
    expect(touched).toEqual([]);
  });
});
