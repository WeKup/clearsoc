import { defineConfig } from "@playwright/test";

/**
 * Contrôles en mode développement (`next dev`). En production, React ne signale pas
 * les écarts d'hydratation : seul le mode dev les montre dans la console.
 *
 * Next.js refuse deux `next dev` dans le même dossier : si un serveur de dev tourne
 * déjà sur le port 3000, il est réutilisé, sinon il est lancé.
 */
const PORT = 3000;

export default defineConfig({
  testDir: "./dev",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  // Première compilation de chaque route par Turbopack : plus lente qu'en production.
  timeout: 60_000,
  reporter: [["list"]],
  use: {
    baseURL: `http://localhost:${PORT}`,
    colorScheme: "dark",
    locale: "fr-FR",
    timezoneId: "UTC",
  },
  projects: [{ name: "dev", use: { viewport: { width: 1440, height: 900 } } }],
  webServer: {
    command: `npm run dev -- --port ${PORT}`,
    cwd: "../apps/web",
    url: `http://localhost:${PORT}`,
    timeout: 120_000,
    reuseExistingServer: true,
    stdout: "ignore",
    stderr: "pipe",
  },
});
