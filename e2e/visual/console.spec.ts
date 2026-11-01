import { expect, test } from "@playwright/test";

/**
 * Aucune erreur ni avertissement dans la console (hydratation, clés React, API
 * dépréciées…) sur chaque écran. Les captures ne voient pas ces problèmes.
 */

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
