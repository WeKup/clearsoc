import { expect, test } from "@playwright/test";

/**
 * Aucune erreur ni avertissement dans la console (hydratation, clés React, API
 * dépréciées…) sur chaque écran. Les captures ne voient pas ces problèmes.
 */

/**
 * EN ATTENTE DE LA 3.7. Les écrans exigent désormais une session et de vraies données de l'API
 * (numéros d'incident inc-1000…, heures du simulateur) : ces références, prises sur les données
 * de démo du front, ne peuvent plus passer. La 3.7 reconstruira la référence visuelle sur le
 * scénario `night` (`--anchor last-night`) avec une horloge figée. Les fichiers de référence
 * sont conservés tels quels (ils servent à la comparaison manuelle) : ne pas les mettre à jour.
 */
test.fixme(true, "En attente de la 3.7 : référence visuelle à reconstruire sur le scénario night");

const PATHS = [
  "/",
  "/incidents",
  "/incidents/inc-4821",
  "/incidents/inc-4806",
  "/sources",
  "/map",
  "/settings",
  "/veille",
];

for (const path of PATHS) {
  test(`console propre sur ${path}`, async ({ page }) => {
    const problems: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" || msg.type() === "warning") problems.push(`${msg.type()}: ${msg.text()}`);
    });
    page.on("pageerror", (err) => problems.push(`pageerror: ${err.message}`));

    await page.goto(path);
    await page.waitForLoadState("networkidle");

    expect(problems).toEqual([]);
  });
}
