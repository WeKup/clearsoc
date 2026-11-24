"use client";

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api, goToLogin, refreshSession } from "@/lib/api/browser";
import { API_PREFIX } from "@/lib/api/client";
import { createStream, type StreamMessage } from "./stream";

type Listener = (message: StreamMessage) => void;
type Subscribe = (listener: Listener) => () => void;

/** Sans fournisseur (rendu serveur, tests) : aucun abonnement. */
const NO_SUBSCRIPTION: Subscribe = () => () => undefined;
const RealtimeContext = createContext<Subscribe>(NO_SUBSCRIPTION);

/**
 * Ouvre le flux `/api/v1/stream` pour tout l'espace connecté (un seul par onglet) et diffuse
 * ses messages aux écrans, qui rechargent seulement ce qui les concerne.
 */
export function RealtimeProvider({ children }: { children: ReactNode }) {
  const listeners = useRef(new Set<Listener>());
  const [subscribe] = useState<Subscribe>(() => (listener: Listener) => {
    listeners.current.add(listener);
    return () => {
      listeners.current.delete(listener);
    };
  });

  useEffect(() => {
    if (typeof EventSource === "undefined") return;
    const stream = createStream({
      url: `${API_PREFIX}/stream`,
      createSource: (url) => new EventSource(url, { withCredentials: true }),
      refresh: refreshSession,
      // 401 : le client rafraîchit puis renvoie à la connexion ; panne réseau : ignorée.
      check: () => api.get("/me").then(() => undefined, () => undefined),
      onMessage: (message) => {
        for (const listener of [...listeners.current]) listener(message);
      },
      onLogin: goToLogin,
    });
    stream.start();
    return () => stream.stop();
  }, []);

  return <RealtimeContext.Provider value={subscribe}>{children}</RealtimeContext.Provider>;
}

/** Délai de regroupement : plusieurs événements d'affilée ne font qu'une relecture. */
const COALESCE_MS = 150;

/**
 * Données d'un écran, rechargées sur les messages du flux qui le concernent (`relevant`) et
 * sur `reset`. Les relectures sont regroupées, jamais en parallèle ; une erreur garde les
 * données affichées (le prochain message ou le rechargement manuel y remédiera).
 */
export function useLive<T>(
  initial: T,
  load: () => Promise<T>,
  relevant: (message: Extract<StreamMessage, { kind: "event" }>) => boolean,
): T {
  const subscribe = useContext(RealtimeContext);
  const [data, setData] = useState(initial);
  const latest = useRef({ load, relevant });
  useEffect(() => {
    latest.current = { load, relevant };
  });

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    let running = false;
    let again = false;
    let alive = true;

    const run = async () => {
      if (running) {
        again = true;
        return;
      }
      running = true;
      try {
        const next = await latest.current.load();
        if (alive) setData(next);
      } catch {
        // Données conservées.
      } finally {
        running = false;
        if (again && alive) {
          again = false;
          void run();
        }
      }
    };

    const unsubscribe = subscribe((message) => {
      if (message.kind === "event" && !latest.current.relevant(message)) return;
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        void run();
      }, COALESCE_MS);
    });
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
      unsubscribe();
    };
  }, [subscribe]);

  return data;
}

export const anyEvent = () => true;
export const sourceEvent = (m: { type: string }) => m.type === "source.updated";
export const incidentEvent = (m: { type: string }) => m.type !== "source.updated";
