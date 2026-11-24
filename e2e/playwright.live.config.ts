import { defineConfig } from "@playwright/test";

/**
 * Tests de bout en bout contre la vraie API. La stack (Postgres, Redis, API sur :8000 avec
 * `APP_ORIGIN=http://localhost:3100` et `DEMO_MODE=1`) est démarrée à part ; le front est
 * construit puis servi ici.
 */
const PORT = 3100;

export default defineConfig({
  testDir: "./live",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  reporter: [["list"]],
  use: {
    baseURL: `http://localhost:${PORT}`,
    colorScheme: "dark",
    locale: "fr-FR",
    timezoneId: "UTC",
  },
  projects: [{ name: "live", use: { viewport: { width: 1440, height: 900 } } }],
  webServer: {
    command: `npm run start -- --port ${PORT}`,
    cwd: "../apps/web",
    url: `http://localhost:${PORT}/login`,
    timeout: 120_000,
    reuseExistingServer: true,
    stdout: "ignore",
    stderr: "pipe",
  },
});
