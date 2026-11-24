import { CSRF_HEADER } from "./csrf";

/**
 * Refresh de session sérialisé entre les onglets.
 *
 * L'API fait tourner le jeton de refresh à chaque usage et révoque toute la famille quand
 * un jeton déjà consommé revient (2.8). Deux onglets qui rafraîchissent en même temps
 * envoient le même cookie : le second est vu comme une réutilisation et la session tombe.
 *
 * - Web Locks : un seul refresh à la fois pour toute l'origine. L'onglet suivant envoie le
 *   cookie déjà renouvelé (valide), ou saute son refresh si un autre onglet vient de le faire.
 * - Repli sans Web Locks : élection par BroadcastChannel. Chaque onglet annonce sa demande,
 *   la plus ancienne l'emporte, les autres attendent son résultat.
 * - Dans un onglet, des 401 simultanés partagent le même refresh.
 *
 * Aucun jeton ne transite par ce module ni par le canal : seulement « refresh fait / raté ».
 */

export interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

export interface ChannelLike {
  postMessage(message: unknown): void;
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
  removeEventListener(type: "message", listener: (event: MessageEvent) => void): void;
}

export interface RefresherOptions {
  fetch: (input: string, init: RequestInit) => Promise<Response>;
  /** `navigator.locks`, ou `null` (repli). */
  locks: LockManagerLike | null;
  /** Canal partagé par les onglets, ou `null`. */
  channel: ChannelLike | null;
  csrf: () => string | null;
  now?: () => number;
}

export interface Refresher {
  /** `true` si la session est valide après l'appel (refresh fait ici ou ailleurs). */
  refresh(): Promise<boolean>;
}

export const REFRESH_PATH = "/api/v1/auth/refresh";
const LOCK_NAME = "clearsoc:auth-refresh";
/** Repli : durée pendant laquelle on écoute les demandes concurrentes. */
const ELECTION_MS = 60;
/** Repli : attente maximale du résultat d'un autre onglet. */
const FOLLOW_TIMEOUT_MS = 8_000;

type Message =
  | { kind: "claim"; tab: string; at: number }
  | { kind: "busy"; tab: string }
  | { kind: "done"; tab: string; ok: boolean };

function isMessage(value: unknown): value is Message {
  if (typeof value !== "object" || value === null) return false;
  const m = value as Record<string, unknown>;
  if (typeof m.tab !== "string") return false;
  return (
    (m.kind === "claim" && typeof m.at === "number") ||
    m.kind === "busy" ||
    (m.kind === "done" && typeof m.ok === "boolean")
  );
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function randomId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function createRefresher(options: RefresherOptions): Refresher {
  const { fetch, locks, channel, csrf } = options;
  const now = options.now ?? (() => performance.now() + performance.timeOrigin);
  const tab = randomId();

  let inflight: Promise<boolean> | null = null;
  /** Dernier refresh réussi connu (ici ou dans un autre onglet). */
  let lastSuccessAt = Number.NEGATIVE_INFINITY;
  /** Repli : demandes récentes des autres onglets (heure annoncée, heure de réception). */
  const claims = new Map<string, { at: number; receivedAt: number }>();
  let busyTab: string | null = null;
  let leading = false;
  const followers = new Set<(ok: boolean | null) => void>();

  channel?.addEventListener("message", (event) => {
    const message: unknown = event.data;
    if (!isMessage(message) || message.tab === tab) return;
    switch (message.kind) {
      case "claim":
        claims.set(message.tab, { at: message.at, receivedAt: now() });
        if (leading) channel.postMessage({ kind: "busy", tab } satisfies Message);
        break;
      case "busy":
        busyTab = message.tab;
        break;
      case "done":
        // Toutes les demandes en cours sont servies par ce résultat.
        claims.clear();
        if (busyTab === message.tab) busyTab = null;
        if (message.ok) lastSuccessAt = now();
        for (const resolve of followers) resolve(message.ok);
        followers.clear();
        break;
    }
  });

  async function post(): Promise<boolean> {
    const token = csrf();
    let ok = false;
    try {
      const response = await fetch(REFRESH_PATH, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: token ? { [CSRF_HEADER]: token } : {},
      });
      ok = response.status === 204;
    } catch {
      ok = false;
    }
    if (ok) lastSuccessAt = now();
    channel?.postMessage({ kind: "done", tab, ok } satisfies Message);
    return ok;
  }

  async function withLocks(lockManager: LockManagerLike, requestedAt: number): Promise<boolean> {
    return lockManager.request(LOCK_NAME, async () => {
      // Laisse arriver l'annonce d'un onglet qui vient de libérer le verrou.
      await sleep(0);
      if (lastSuccessAt >= requestedAt) return true;
      return post();
    });
  }

  function follow(): Promise<boolean | null> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        followers.delete(done);
        resolve(null);
      }, FOLLOW_TIMEOUT_MS);
      const done = (ok: boolean | null) => {
        clearTimeout(timer);
        resolve(ok);
      };
      followers.add(done);
    });
  }

  async function withElection(bus: ChannelLike, requestedAt: number): Promise<boolean> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (lastSuccessAt >= requestedAt) return true;
      if (busyTab === null) {
        const at = now();
        bus.postMessage({ kind: "claim", tab, at } satisfies Message);
        await sleep(ELECTION_MS);
        if (lastSuccessAt >= requestedAt) return true;
        const recent = now() - 4 * ELECTION_MS;
        const earlier = [...claims].some(
          ([other, claim]) =>
            claim.receivedAt >= recent && (claim.at < at || (claim.at === at && other < tab)),
        );
        if (!earlier && busyTab === null) {
          leading = true;
          try {
            return await post();
          } finally {
            leading = false;
          }
        }
      }
      // Un autre onglet rafraîchit : on attend son résultat.
      const ok = await follow();
      if (ok !== null) return ok;
      // Pas de réponse (onglet fermé en route) : on recommence l'élection.
      busyTab = null;
      claims.clear();
    }
    return post();
  }

  function run(): Promise<boolean> {
    const requestedAt = now();
    if (locks) return withLocks(locks, requestedAt);
    if (channel) return withElection(channel, requestedAt);
    return post();
  }

  return {
    refresh() {
      inflight ??= run().finally(() => {
        inflight = null;
      });
      return inflight;
    },
  };
}
