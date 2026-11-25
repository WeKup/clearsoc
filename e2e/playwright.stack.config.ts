import { defineConfig, devices } from "@playwright/test";
import { BASE_URL } from "./stack/stack";

/**
 * Tests de bout en bout sur la stack DOCKER (le vrai compose.yml, projet `clearsoc-e2e`, port
 * 3391) : `npm run stack`. `global-setup` construit et démarre la stack, rejoue la démo
 * (night, puis hostile dans un autre compte) ; `global-teardown` la supprime (E2E_KEEP=1 pour la
 * garder). Pour développer vite, `e2e/live` vise une stack locale.
 *
 * Ordre : les captures d'abord (aucun statut n'a encore changé), puis le parcours (qui change des
 * statuts), puis la vue mobile, puis la sécurité (compte à part). Un seul worker : les tests
 * partagent une base, et la limite de connexion est de 30 par minute et par adresse.
 */
export default defineConfig({
  testDir: "./stack",
  testMatch: /.*\.spec\.ts/,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  globalTimeout: 3_600_000,
  globalSetup: "./stack/global-setup.ts",
  globalTeardown: "./stack/global-teardown.ts",
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report-stack" }]],
  snapshotPathTemplate: "{testDir}/__screenshots__/{projectName}/{arg}{ext}",
  expect: {
    timeout: 10_000,
    toHaveScreenshot: { animations: "disabled", caret: "hide", maxDiffPixelRatio: 0.002 },
  },
  use: {
    baseURL: BASE_URL,
    colorScheme: "dark",
    locale: "fr-FR",
    timezoneId: "Europe/Paris",
    deviceScaleFactor: 1,
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "visual-desktop",
      testMatch: /visual\.spec\.ts/,
      use: { viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" },
    },
    {
      name: "visual-mobile",
      testMatch: /visual\.spec\.ts/,
      dependencies: ["visual-desktop"],
      use: { ...devices["Pixel 7"], viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, reducedMotion: "reduce" },
    },
    {
      name: "desktop",
      testMatch: /(journey|security|behavior|console)\.spec\.ts/,
      dependencies: ["visual-mobile"],
      use: { viewport: { width: 1440, height: 900 } },
    },
    {
      name: "mobile",
      testMatch: /(mobile|security)\.spec\.ts/,
      dependencies: ["desktop"],
      use: { ...devices["Pixel 7"], viewport: { width: 390, height: 844 } },
    },
  ],
});
