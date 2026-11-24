import type { ApiStreamEventType } from "@/lib/types";

/**
 * Flux temps réel (`GET /api/v1/stream`, Server-Sent Events) : validation des messages,
 * reconnexion avec attente croissante, fin de session. Aucune dépendance au DOM ni à React
 * (testé avec un faux EventSource).
 *
 * Le navigateur envoie les cookies de session lui-même : aucun jeton n'est lu ni mis dans
 * l'URL. Un message est minimal (`{type, id}`) ; c'est l'appelant qui relit la ressource.
 */

export type StreamMessage =
  | { kind: "event"; type: ApiStreamEventType; id: string }
  /** Reprise impossible ou coupure : tout recharger. */
  | { kind: "reset" };

export interface EventSourceLike {
  addEventListener(type: string, listener: (event: { data?: string }) => void): void;
  close(): void;
}

export interface StreamOptions {
  url: string;
  createSource: (url: string) => EventSourceLike;
  /** Rafraîchit la session ; `true` si elle est de nouveau valide. */
  refresh: () => Promise<boolean>;
  onMessage: (message: StreamMessage) => void;
  /**
   * Sonde de session, appelée dès la deuxième erreur d'affilée : EventSource ne dit pas si un
   * refus est un 401 (session perdue) ou une panne réseau. La sonde (une requête authentifiée
   * ordinaire) rafraîchit la session ou renvoie à la connexion elle-même ; une panne est ignorée.
   */
  check?: () => Promise<void>;
  /** Session perdue pour de bon : retour à la connexion. */
  onLogin: () => void;
  now?: () => number;
  random?: () => number;
}

export interface Stream {
  start(): void;
  stop(): void;
}

const INCIDENT_ID = /^inc-[1-9][0-9]{3,8}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const EVENT_TYPES: Record<ApiStreamEventType, RegExp> = {
  "incident.created": INCIDENT_ID,
  "incident.updated": INCIDENT_ID,
  "source.updated": UUID,
};

/** Attente avant de se reconnecter : 1 s, 2 s, 4 s… plafonnée. */
const BASE_DELAY_MS = 1_000;
const MAX_DELAY_MS = 30_000;
/**
 * Un flux qui se termine moins d'une minute après un refresh réussi n'est pas une expiration
 * normale (un jeton dure 15 min) : on ne boucle pas, retour direct à la connexion.
 */
const REFRESH_GRACE_MS = 60_000;

function parseEvent(type: ApiStreamEventType, data: string | undefined): StreamMessage | null {
  if (typeof data !== "string" || data.length > 512) return null;
  let body: unknown;
  try {
    body = JSON.parse(data);
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) return null;
  const record = body as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== 2 || record.type !== type || typeof record.id !== "string") return null;
  if (!EVENT_TYPES[type].test(record.id)) return null;
  return { kind: "event", type, id: record.id };
}

export function createStream(options: StreamOptions): Stream {
  const { url, createSource, refresh, onMessage, onLogin } = options;
  const now = options.now ?? (() => Date.now());
  const random = options.random ?? Math.random;

  let source: EventSourceLike | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = true;
  let attempts = 0;
  /** Vrai après une coupure ou une reprise de session : le prochain « open » recharge tout. */
  let needsReset = false;
  let lastRefreshOkAt = Number.NEGATIVE_INFINITY;

  function detach() {
    source?.close();
    source = null;
  }

  function schedule() {
    if (stopped || timer) return;
    const delay = Math.min(MAX_DELAY_MS, BASE_DELAY_MS * 2 ** attempts);
    attempts += 1;
    timer = setTimeout(() => {
      timer = null;
      connect();
    }, delay + Math.floor(random() * 250));
  }

  async function sessionEnded() {
    detach();
    if (now() - lastRefreshOkAt < REFRESH_GRACE_MS) {
      stopped = true;
      onLogin();
      return;
    }
    const ok = await refresh();
    if (stopped) return;
    if (!ok) {
      stopped = true;
      onLogin();
      return;
    }
    lastRefreshOkAt = now();
    needsReset = true;
    connect();
  }

  function connect() {
    if (stopped) return;
    detach();
    const current = createSource(url);
    source = current;
    const live = () => !stopped && source === current;

    current.addEventListener("open", () => {
      if (!live()) return;
      attempts = 0;
      if (needsReset) {
        needsReset = false;
        onMessage({ kind: "reset" });
      }
    });
    for (const type of Object.keys(EVENT_TYPES) as ApiStreamEventType[]) {
      current.addEventListener(type, (event) => {
        if (!live()) return;
        const message = parseEvent(type, event.data);
        if (message) onMessage(message);
      });
    }
    current.addEventListener("reset", () => {
      if (live()) onMessage({ kind: "reset" });
    });
    current.addEventListener("session.ended", () => {
      if (live()) void sessionEnded();
    });
    current.addEventListener("error", () => {
      if (!live()) return;
      // Coupure ou refus : on gère la reconnexion nous-mêmes (le navigateur ne rouvre pas
      // un flux refusé en 401/429), et les événements manqués ne sont pas rejoués.
      detach();
      needsReset = true;
      if (attempts >= 1) void options.check?.();
      schedule();
    });
  }

  return {
    start() {
      if (!stopped) return;
      stopped = false;
      connect();
    },
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = null;
      detach();
    },
  };
}
