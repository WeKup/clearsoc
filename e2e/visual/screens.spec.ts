import { expect, test, type Page } from "@playwright/test";

/**
 * Captures de référence de chaque écran, sur les données de démo.
 * Créées avant la montée de Next.js (étape 2.1) et réutilisées au branchement
 * du front sur l'API (étape 3.5) : toute différence visuelle fait échouer le test.
 *
 * Mettre à jour les références (seulement après relecture du diff) :
 *   npm run visual:update
 */

/**
 * EN ATTENTE DE LA 3.7. Les écrans exigent désormais une session et de vraies données de l'API
 * (numéros d'incident inc-1000…, heures du simulateur) : ces références, prises sur les données
 * de démo du front, ne peuvent plus passer. La 3.7 reconstruira la référence visuelle sur le
 * scénario `night` (`--anchor last-night`) avec une horloge figée. Les fichiers de référence
 * sont conservés tels quels (ils servent à la comparaison manuelle) : ne pas les mettre à jour.
 */
test.fixme(true, "En attente de la 3.7 : référence visuelle à reconstruire sur le scénario night");

const INCIDENT_IDS = [
  "inc-4821",
  "inc-4819",
  "inc-4818",
  "inc-4815",
  "inc-4813",
  "inc-4811",
  "inc-4809",
  "inc-4806",
] as const;

const PAGES: ReadonlyArray<{ name: string; path: string }> = [
  { name: "dashboard", path: "/" },
  { name: "incidents", path: "/incidents" },
  ...INCIDENT_IDS.map((id) => ({ name: `incident-${id}`, path: `/incidents/${id}` })),
  { name: "sources", path: "/sources" },
  { name: "map", path: "/map" },
  { name: "settings", path: "/settings" },
  { name: "veille", path: "/veille" },
  { name: "terminal", path: "/terminal" },
];

/** Page chargée, polices prêtes, plus aucune requête en cours. */
async function settle(page: Page) {
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
}

for (const { name, path } of PAGES) {
  test(`écran ${name}`, async ({ page }) => {
    await page.goto(path);
    await settle(page);
    await expect(page).toHaveScreenshot(`${name}.png`, { fullPage: true });
  });
}

test("palette de commandes ouverte", async ({ page }) => {
  await page.goto("/");
  await settle(page);
  // Le bouton du header est masqué en mobile : le raccourci clavier marche partout.
  await page.keyboard.press("Control+K");
  await expect(page.getByRole("dialog", { name: "Palette de commandes" })).toBeVisible();
  await expect(page).toHaveScreenshot("palette.png");
});

test("modale d'ajout de source, étape AWS", async ({ page }) => {
  await page.goto("/sources");
  await settle(page);
  await page.getByRole("button", { name: "Ajouter une source" }).click();
  await page.getByRole("button", { name: "Amazon Web Services" }).click();
  await expect(page.getByRole("dialog", { name: "Ajouter une source" })).toBeVisible();
  await expect(page).toHaveScreenshot("add-source-aws.png");
});

test("raisonnement déplié", async ({ page }) => {
  await page.goto("/incidents/inc-4821");
  await settle(page);
  await page.getByRole("button", { name: "Pourquoi c'est suspect" }).click();
  await expect(page.getByText("La clé est valide", { exact: false })).toBeVisible();
  await expect(page).toHaveScreenshot("incident-reasoning-open.png", { fullPage: true });
});

test("drawer de navigation (mobile)", async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== "mobile", "Le drawer n'existe qu'en mobile.");
  await page.goto("/");
  await settle(page);
  await page.getByRole("button", { name: "Ouvrir le menu" }).click();
  await expect(page.getByRole("dialog", { name: "Menu de navigation" })).toBeVisible();
  await expect(page).toHaveScreenshot("drawer.png");
});
