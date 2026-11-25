import { expect, test, type Cookie, type Page } from "@playwright/test";
import { apiGet, login, settle } from "./support";

/**
 * Référence visuelle de chaque écran, sur la stack Docker et le scénario `night` ancré sur la
 * nuit dernière, bureau (1440×900) et mobile (390×844).
 *
 * Captures identiques d'un lancement à l'autre :
 * - la stack repart de zéro à chaque lancement (global-setup : `down -v`), donc mêmes numéros
 *   d'incident (inc-1000 à inc-1006), mêmes textes, mêmes sources ;
 * - l'horloge du NAVIGATEUR est figée une minute après le dernier incident détecté : les durées
 *   relatives (« il y a 1 min ») sont les mêmes à chaque fois ;
 * - les heures d'ingestion (`<time>`) dépendent de l'instant réel du lancement : masquées.
 *   Les heures des événements (« À 03:11 UTC… ») viennent du scénario : elles, sont comparées ;
 * - mouvement réduit (Framer Motion en fondus, carte statique), animations neutralisées.
 *
 * Réserve connue : les événements de la nuit sont placés à 23h → 8h HEURE DE PARIS ; au passage
 * heure d'été / heure d'hiver, leurs heures UTC (affichées dans les textes) bougent d'une heure.
 * Les références sont valables pour l'heure d'hiver (CET) ; en cas d'écart d'une heure pile sur
 * les textes en UTC, relire puis régénérer (`npm run stack:update`).
 *
 * Mettre à jour (après relecture du diff) : npm run stack:update
 */

async function freezeClock(page: Page): Promise<void> {
  const { items } = await apiGet<{ items: Array<{ detectedAt: string }> }>(page, "/incidents?limit=100");
  const newest = Math.max(...items.map((i) => Date.parse(i.detectedAt)));
  await page.clock.setFixedTime(new Date(newest + 60_000));
}

async function shoot(page: Page, name: string, fullPage = true): Promise<void> {
  await settle(page);
  // Ni focus (le lien d'évitement « Aller au contenu » s'affiche au focus et flotte sur une capture
  // pleine page), ni défilement résiduel d'une interaction précédente.
  await page.evaluate(() => {
    (document.activeElement as HTMLElement | null)?.blur();
    window.scrollTo(0, 0);
  });
  await expect(page).toHaveScreenshot(`${name}.png`, { fullPage, mask: [page.locator("time")] });
}

test.describe("sans session", () => {
  test("connexion", async ({ page }) => {
    await page.goto("/login");
    await shoot(page, "login");
  });

  test("inscription", async ({ page }) => {
    await page.goto("/register");
    await shoot(page, "register");
  });
});

test.describe("avec session", () => {
  // Une seule connexion par projet : la limite est de 30 connexions par minute et par adresse, et
  // ce fichier prend près de 40 captures. Les cookies sont rejoués dans chaque contexte (aucun
  // refresh n'a lieu en quelques minutes : le jeton d'accès vit 15 min).
  let session: Cookie[] = [];

  test.beforeAll(async ({ browser }, testInfo) => {
    const context = await browser.newContext(testInfo.project.use);
    const page = await context.newPage();
    await login(page);
    session = await context.cookies();
    await context.close();
  });

  test.beforeEach(async ({ page }) => {
    await page.context().addCookies(session);
    await page.goto("/");
    await freezeClock(page);
  });

  const SCREENS: ReadonlyArray<readonly [string, string]> = [
    ["dashboard", "/"],
    ["incidents", "/incidents"],
    ["sources", "/sources"],
    ["map", "/map"],
    ["settings", "/settings"],
    ["veille", "/veille"],
    ["terminal", "/terminal"],
  ];

  for (const [name, path] of SCREENS) {
    test(`écran ${name}`, async ({ page }) => {
      await page.goto(path);
      await shoot(page, name, name !== "map");
    });
  }

  // Un incident par numéro : night donne inc-1000 à inc-1006, dans l'ordre de détection.
  for (let n = 1000; n <= 1006; n++) {
    test(`incident inc-${n}`, async ({ page }) => {
      await page.goto(`/incidents/inc-${n}`);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await shoot(page, `incident-inc-${n}`);
    });
  }

  test("incident de clé exposée, raisonnement déplié", async ({ page }) => {
    await page.goto("/incidents/inc-1006");
    await page.getByRole("button", { name: "Pourquoi c'est suspect" }).click();
    await expect(page.getByRole("button", { name: "Pourquoi c'est suspect" })).toHaveAttribute("aria-expanded", "true");
    await page.waitForTimeout(600); // fin de l'affichage du raisonnement (hauteur, défilement)
    await shoot(page, "incident-reasoning-open");
  });

  test("palette de commandes ouverte", async ({ page }) => {
    await page.goto("/");
    await settle(page);
    // Le bouton du header est masqué en mobile : le raccourci clavier marche partout.
    await page.keyboard.press("Control+K");
    await expect(page.getByRole("dialog", { name: "Palette de commandes" })).toBeVisible();
    await shoot(page, "palette", false);
  });

  test("modale d'ajout de source, étape AWS", async ({ page }) => {
    await page.goto("/sources");
    await settle(page);
    await page.getByRole("button", { name: "Ajouter une source" }).click();
    await page.getByRole("button", { name: "Amazon Web Services" }).click();
    await expect(page.getByRole("dialog", { name: "Ajouter une source" })).toBeVisible();
    await shoot(page, "add-source-aws", false);
  });

  test("drawer de navigation (mobile)", async ({ page }, testInfo) => {
    test.skip(testInfo.project.name !== "visual-mobile", "Le drawer n'existe qu'en mobile.");
    await page.goto("/");
    await settle(page);
    await page.getByRole("button", { name: "Ouvrir le menu" }).click();
    await expect(page.getByRole("dialog", { name: "Menu de navigation" })).toBeVisible();
    await shoot(page, "drawer", false);
  });
});
