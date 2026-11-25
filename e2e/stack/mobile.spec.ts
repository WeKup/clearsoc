import { expect, test } from "@playwright/test";
import { apiGet, expectNoHorizontalScroll, incidents, login, settle } from "./support";

/**
 * Vue mobile (390×844, tactile) sur la stack Docker : lecture seule, pas de changement de statut
 * (le parcours bureau s'en charge). Sidebar → drawer, grilles → une colonne, aucun scroll
 * horizontal de la page.
 */

test.beforeEach(async ({ page }) => {
  await login(page);
});

test("tableau de bord : briefing lisible, une colonne, pas de scroll horizontal", async ({ page }) => {
  await expect(page.getByText("2 incidents critiques")).toBeVisible();
  await expect(page.getByText("5 alertes à checker")).toBeVisible();
  await settle(page);
  await expectNoHorizontalScroll(page);
  // La barre latérale fixe du bureau n'existe pas ici.
  await expect(page.getByRole("complementary", { name: "Barre latérale" })).toBeHidden();
});

test("drawer : s'ouvre, navigue vers les incidents, se referme", async ({ page }) => {
  await page.getByRole("button", { name: "Ouvrir le menu" }).click();
  const drawer = page.getByRole("dialog", { name: "Menu de navigation" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("link", { name: "Incidents" }).first().click();
  await page.waitForURL(/\/incidents$/);
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("feed").getByRole("link").first()).toBeVisible();
  await expectNoHorizontalScroll(page);
});

test("incident de clé exposée : texte, playbook et actions tiennent dans l'écran", async ({ page }) => {
  const key = (await incidents(page)).find((i) => /Clé d'accès AWS/.test(i.title));
  expect(key).toBeDefined();
  await page.goto(`/incidents/${key!.id}`);
  await expect(page.getByRole("heading", { level: 1, name: key!.title })).toBeVisible();
  await expect(page.getByText("AKIA••••MPLE").first()).toBeVisible();
  await expect(page.getByRole("checkbox")).toHaveCount(5);
  await settle(page);
  await expectNoHorizontalScroll(page);
  // Les boutons de statut restent atteignables au doigt (cible d'au moins 24 px, WCAG 2.2).
  for (const name of ["Acknowledge", "Resolve", "Escalate"]) {
    const box = await page.getByRole("button", { name }).boundingBox();
    expect(box, name).not.toBeNull();
    expect(box!.height, name).toBeGreaterThanOrEqual(24);
    expect(box!.x + box!.width, name).toBeLessThanOrEqual(390);
  }
});

test("carte des attaques : la liste des 6 attaques, l'attribution DB-IP", async ({ page }) => {
  await page.goto("/map");
  const panel = page.getByRole("complementary", { name: "Attaques détectées" });
  await expect(panel.getByRole("heading", { name: "Attaques détectées" })).toBeVisible();
  await expect(panel.getByRole("listitem").first()).toBeVisible();
  const total = await apiGet<{ items: unknown[] }>(page, "/attacks?period=30d");
  expect(total.items).toHaveLength(6);
  await expect(page.getByRole("link", { name: "IP Geolocation by DB-IP" })).toBeVisible();
});

test("sources : la modale d'ajout tient dans l'écran", async ({ page }) => {
  await page.goto("/sources");
  await settle(page);
  await expect(page.getByText("Démo · acme-corp").first()).toBeVisible();
  await page.getByRole("button", { name: "Ajouter une source" }).click();
  const dialog = page.getByRole("dialog", { name: "Ajouter une source" });
  await expect(dialog).toBeVisible();
  const box = await dialog.boundingBox();
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(390);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expectNoHorizontalScroll(page);
});
