import { expect, test, type Page } from "@playwright/test";

/**
 * EN ATTENTE DE LA 3.7. Les écrans exigent désormais une session et de vraies données de l'API
 * (numéros d'incident inc-1000…, heures du simulateur) : ces références, prises sur les données
 * de démo du front, ne peuvent plus passer. La 3.7 reconstruira la référence visuelle sur le
 * scénario `night` (`--anchor last-night`) avec une horloge figée. Les fichiers de référence
 * sont conservés tels quels (ils servent à la comparaison manuelle) : ne pas les mettre à jour.
 */
test.fixme(true, "En attente de la 3.7 : référence visuelle à reconstruire sur le scénario night");


/**
 * Aucune erreur d'hydratation (ni autre erreur ou avertissement console) en mode dev,
 * avec et sans « réduire les animations ». Le Dashboard avec reduced motion est le
 * cas qui échouait avant l'étape 2.2 bis (useReducedMotion de Framer Motion).
 */

const PATHS = ["/", "/incidents", "/incidents/inc-4821", "/sources", "/map", "/settings"];

/** Messages connus, sans rapport avec un défaut : chacun est justifié. */
const KNOWN = [
  // Framer Motion prévient le développeur quand le système réduit les animations (dev uniquement).
  /You have Reduced Motion enabled on your device/,
];

function collectProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (msg) => {
    const type = msg.type();
    if (type !== "error" && type !== "warning") return;
    const text = msg.text();
    if (KNOWN.some((re) => re.test(text))) return;
    problems.push(`${type}: ${text.split("\n")[0]}`);
  });
  page.on("pageerror", (err) => problems.push(`pageerror: ${err.message.split("\n")[0]}`));
  return problems;
}

for (const reducedMotion of ["reduce", "no-preference"] as const) {
  test.describe(`reduced motion = ${reducedMotion}`, () => {
    test.use({ reducedMotion });

    for (const path of PATHS) {
      test(`hydratation propre sur ${path}`, async ({ page }) => {
        const problems = collectProblems(page);
        await page.goto(path);
        await page.waitForLoadState("networkidle");
        // Laisse à React le temps de terminer l'hydratation et de signaler un écart.
        await page.waitForTimeout(500);
        expect(problems).toEqual([]);
      });
    }
  });
}
