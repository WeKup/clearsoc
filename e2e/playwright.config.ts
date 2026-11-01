import { defineConfig } from "@playwright/test";

/**
 * Régression visuelle du front. Le build de production de apps/web est servi sur
 * un port dédié (3100) pour ne pas entrer en conflit avec un `npm run dev` ouvert.
 *
 * Rendu déterministe : viewport fixe, prefers-reduced-motion (Framer Motion
 * réduit aux fondus, carte statique), fuseau et locale fixés.
 */
const PORT = 3100;

export default defineConfig({
  testDir: "./visual",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"], ["html", { open: "never" }]],
  expect: {
    toHaveScreenshot: {
      animations: "disabled",
      caret: "hide",
      // Tolérance faible : anticrénelage du texte et du canvas.
      maxDiffPixelRatio: 0.002,
    },
  },
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    reducedMotion: "reduce",
    colorScheme: "dark",
    locale: "fr-FR",
    timezoneId: "UTC",
    deviceScaleFactor: 1,
  },
  projects: [
    { name: "desktop", use: { viewport: { width: 1440, height: 900 } } },
    { name: "mobile", use: { viewport: { width: 390, height: 844 }, hasTouch: true } },
  ],
  webServer: {
    command: `npm run build && npm run start -- --port ${PORT} --hostname 127.0.0.1`,
    cwd: "../apps/web",
    url: `http://127.0.0.1:${PORT}`,
    timeout: 300_000,
    reuseExistingServer: false,
    stdout: "ignore",
    stderr: "pipe",
  },
});
