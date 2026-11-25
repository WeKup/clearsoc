import { expect, test, type Page } from "@playwright/test";
import { login, settle } from "./support";

/**
 * Aucune erreur ni avertissement dans la console, sur chaque écran de la stack Docker, avec et
 * sans « réduire les animations ». Remplace l'ancien contrôle d'hydratation en `next dev` : le
 * build de production signale aussi un écart d'hydratation (erreur React minifiée #418, #423,
 * #425) dans `console.error`, et c'est CE build que les utilisateurs reçoivent.
 */

const PATHS = ["/", "/incidents", "/incidents/inc-1006", "/incidents/inc-1000", "/sources", "/map", "/settings", "/veille"];

function collectProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") problems.push(`${msg.type()}: ${msg.text().split("\n")[0]}`);
  });
  page.on("pageerror", (err) => problems.push(`pageerror: ${err.message.split("\n")[0]}`));
  return problems;
}

for (const reducedMotion of ["reduce", "no-preference"] as const) {
  test.describe(`reduced motion = ${reducedMotion}`, () => {
    test.use({ reducedMotion });

    test("console propre sur tous les écrans", async ({ page }) => {
      const problems = collectProblems(page);
      await login(page);
      for (const path of PATHS) {
        await page.goto(path);
        await settle(page);
        // Laisse à React le temps de finir l'hydratation et de signaler un écart.
        await page.waitForTimeout(400);
      }
      expect(problems).toEqual([]);
    });
  });
}
