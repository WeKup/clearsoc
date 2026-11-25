import { compose } from "./stack";

/** Supprime la stack e2e et ses volumes, sauf si E2E_KEEP=1 (itération rapide). */
export default async function globalTeardown(): Promise<void> {
  if (process.env.E2E_KEEP === "1") {
    console.log("[e2e] E2E_KEEP=1 : stack laissée allumée (docker compose -p clearsoc-e2e down -v pour l'arrêter).");
    return;
  }
  compose(["--profile", "demo", "down", "-v", "--remove-orphans"], 300_000);
}
