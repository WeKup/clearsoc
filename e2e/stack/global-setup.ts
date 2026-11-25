import { BASE_URL, DEMO_EMAIL, HOSTILE_EMAIL, compose, demoPassword, ensureEnvFile, writeState } from "./stack";

/**
 * Démarre (ou réutilise) la stack Docker, puis rejoue la démo à chaque lancement : les tests
 * changent des statuts, il faut repartir d'un état connu. `night` va dans le compte de démo,
 * `hostile` dans un AUTRE compte (donc une autre organisation) pour que ses incidents ne
 * touchent ni le briefing (2 critiques, 5 à vérifier) ni les compteurs de `night`.
 *
 * E2E_KEEP=1 laisse la stack allumée à la fin (itérer sans reconstruire ; le build reste en cache).
 * E2E_REUSE=1 ne rejoue PAS la démo (pour écrire un test : les statuts déjà changés restent
 * changés, donc jamais pour la validation finale).
 */
export default async function globalSetup(): Promise<void> {
  ensureEnvFile();
  if (process.env.E2E_REUSE !== "1") {
    // Base vide à chaque lancement : mêmes numéros d'incident, aucune source créée par un test
    // précédent (la purge de la démo ne supprime que les sources de démo).
    console.log("[e2e] stack Docker : remise à zéro (volumes supprimés)…");
    compose(["--profile", "demo", "down", "-v", "--remove-orphans"], 300_000);
  }
  console.log("[e2e] stack Docker : construction et démarrage…");
  compose(["up", "-d", "--build", "--wait", "--wait-timeout", "900"], 1_800_000);

  if (process.env.E2E_REUSE === "1") {
    writeState({ baseURL: BASE_URL, password: demoPassword(), demoEmail: DEMO_EMAIL, hostileEmail: HOSTILE_EMAIL });
    console.log("[e2e] E2E_REUSE=1 : démo non rejouée.");
    return;
  }

  // Le simulateur respecte la limite de débit du webhook : `night` met environ 4 min 30.
  console.log("[e2e] démo night (environ 4 min 30)…");
  compose(["--profile", "demo", "run", "--rm", "simulate"], 900_000);

  console.log("[e2e] scénario hostile (second compte)…");
  compose(
    [
      "--profile",
      "demo",
      "run",
      "--rm",
      "-e",
      `CLEARSOC_DEMO_EMAIL=${HOSTILE_EMAIL}`,
      "simulate",
      "python",
      "-m",
      "scripts.simulate",
      "hostile",
      "--anchor",
      "last-night",
      "--reset",
    ],
    600_000,
  );

  writeState({ baseURL: BASE_URL, password: demoPassword(), demoEmail: DEMO_EMAIL, hostileEmail: HOSTILE_EMAIL });
  console.log("[e2e] prêt.");
}
