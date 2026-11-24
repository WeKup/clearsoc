import { createApiClient, type ApiClient } from "./client";
import { readCsrfToken } from "./csrf";
import { createRefresher, type ChannelLike, type Refresher } from "./refresh";

/** Instances du navigateur : un client et un refresher par onglet, créés au premier usage. */

let refresher: Refresher | null = null;

function browserRefresher(): Refresher {
  refresher ??= createRefresher({
    fetch: (input, init) => window.fetch(input, init),
    locks: typeof navigator !== "undefined" && navigator.locks ? navigator.locks : null,
    channel:
      typeof BroadcastChannel === "undefined"
        ? null
        : (new BroadcastChannel("clearsoc:auth") as ChannelLike),
    csrf: () => readCsrfToken(),
  });
  return refresher;
}

/** Rafraîchit la session (sérialisé entre onglets). */
export function refreshSession(): Promise<boolean> {
  return browserRefresher().refresh();
}

/** Retour à la connexion, en revenant ensuite sur la page courante. */
export function goToLogin(): void {
  const next = `${window.location.pathname}${window.location.search}`;
  // Navigation complète voulue : la session est perdue, aucun état client ne doit survivre.
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  window.location.assign(`/login?next=${encodeURIComponent(next)}`);
}

export const api: ApiClient = createApiClient({
  fetch: (input, init) => window.fetch(input, init),
  refresh: refreshSession,
  csrf: () => readCsrfToken(),
  onSessionLost: goToLogin,
});
