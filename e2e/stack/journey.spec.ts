import { randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { apiGet, incidents, login, type ApiIncidentItem } from "./support";

/**
 * Parcours d'un utilisateur sur la stack Docker, avec la démo `night` rejouée par le simulateur
 * (voir global-setup.ts) : briefing, incident de clé exposée, playbook, statuts, temps réel,
 * carte des attaques, action de réponse, nouvelle source, déconnexion.
 *
 * Les tests changent des statuts : chacun a SON incident, et l'ordre du fichier compte.
 */

test.describe.configure({ mode: "serial" });

test.beforeEach(async ({ page }) => {
  await login(page);
});

async function byTitle(page: Page, part: RegExp): Promise<ApiIncidentItem> {
  const found = (await incidents(page)).filter((i) => part.test(i.title));
  expect(found, `un seul incident pour ${part}`).toHaveLength(1);
  return found[0]!;
}

test("briefing : 2 critiques et 5 à vérifier sur la nuit dernière", async ({ page }) => {
  await expect(page.getByText("Pendant que tu dormais")).toBeVisible();
  await expect(page.getByText("23h → 8h")).toBeVisible();
  await expect(page.getByText("2 incidents critiques")).toBeVisible();
  await expect(page.getByText("5 alertes à checker")).toBeVisible();
  await expect(page.getByText("RAS sur 2 sources")).toBeVisible();
  await expect(page.getByRole("feed", { name: "Incidents récents" }).getByRole("article")).toHaveCount(7);

  const list = await incidents(page);
  expect(list.filter((i) => i.severity === "critical")).toHaveLength(2);
  expect(list.filter((i) => i.severity === "warning")).toHaveLength(5);
});

test("incident de clé exposée : un seul incident critique, texte et playbook", async ({ page }) => {
  // Une clé exposée PUIS utilisée = UN incident (corrélation sur l'empreinte), pas deux.
  const key = await byTitle(page, /Clé d'accès AWS/);
  expect(key.severity).toBe("critical");
  expect((await incidents(page)).filter((i) => i.severity === "critical" && /clé/i.test(i.title))).toHaveLength(1);

  await page.goto(`/incidents/${key.id}`);
  await expect(page.getByRole("heading", { level: 1, name: key.title })).toBeVisible();
  await expect(page.getByText("Critique").first()).toBeVisible();

  // Texte rédigé par les règles : la clé est masquée, jamais en clair.
  await expect(page.getByText("AKIA••••MPLE").first()).toBeVisible();
  await expect(page.getByText(/Huit minutes plus tard, elle a été utilisée par le compte deploy-bot/)).toBeVisible();
  await expect(page.getByText(/considérez-la comme compromise et révoquez-la/)).toBeVisible();
  // Ni l'API ni le texte affiché ne portent la clé complète (le placeholder du formulaire
  // d'action est l'exemple de la documentation AWS, pas une donnée).
  const detail = await page.evaluate(async (id) => (await fetch(`/api/v1/incidents/${id}`, { credentials: "same-origin" })).text(), key.id);
  expect(detail).not.toContain("AKIAIOSFODNN7EXAMPLE");
  expect(await page.locator("main").innerText()).not.toContain("AKIAIOSFODNN7EXAMPLE");

  // Playbook : cinq étapes, la première est la désactivation de la clé.
  await expect(page.getByText("0 / 5")).toBeVisible();
  await expect(page.getByRole("checkbox")).toHaveCount(5);
  await expect(page.getByText("Désactiver la clé d'accès")).toBeVisible();
  await expect(page.getByText("Purger l'historique Git")).toBeVisible();
});

test("playbook : la progression survit au rechargement", async ({ page }) => {
  const key = await byTitle(page, /Clé d'accès AWS/);
  await page.goto(`/incidents/${key.id}`);
  const boxes = page.getByRole("checkbox");
  await expect(page.getByText("0 / 5")).toBeVisible();

  await boxes.nth(0).click();
  await expect(boxes.nth(0)).toBeChecked();
  await expect(page.getByText("1 / 5")).toBeVisible();
  await boxes.nth(1).click();
  await expect(page.getByText("2 / 5")).toBeVisible();

  // L'étape cochée est enregistrée côté serveur (partagée entre collègues), pas seulement affichée.
  await expect
    .poll(async () => (await apiGet<{ done: string[] }>(page, `/incidents/${key.id}/playbook-progress`)).done.length)
    .toBe(2);
  await page.reload();
  await expect(page.getByText("2 / 5")).toBeVisible();
  await expect(page.getByRole("checkbox").nth(0)).toBeChecked();
  await expect(page.getByRole("checkbox").nth(1)).toBeChecked();
  await expect(page.getByRole("checkbox").nth(2)).not.toBeChecked();
});

test("statut : le second onglet reçoit un 409 « Déjà fait », pas une erreur", async ({ page, context }) => {
  const target = await byTitle(page, /Brute force depuis 203\.0\.113\.77/);
  const href = `/incidents/${target.id}`;
  const stale = await context.newPage();
  // Sans flux temps réel, cet onglet reste réellement périmé : son bouton est encore actif et le
  // serveur répondra 409 (avec le flux, il suivrait l'autre onglet, voir le test suivant).
  await stale.route("**/api/v1/stream**", (route) => route.abort());
  await page.goto(href);
  await stale.goto(href);
  await expect(stale.getByText("Ouvert", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Acknowledge" }).click();
  await expect(page.getByText("Pris en charge").first()).toBeVisible();

  const answers: number[] = [];
  stale.on("response", (r) => {
    if (r.request().method() === "PATCH" || r.request().method() === "POST") answers.push(r.status());
  });
  await stale.getByRole("button", { name: "Acknowledge" }).click();
  await expect(stale.getByText(/Déjà fait/)).toBeVisible();
  await expect(stale.getByText("Pris en charge").first()).toBeVisible();
  await expect(stale.getByRole("alert").filter({ hasText: /pas pu/ })).toHaveCount(0);
  expect(answers).toContain(409);
});

test("temps réel : un changement fait dans un onglet apparaît dans l'autre sans recharger", async ({ page, context }) => {
  const target = await byTitle(page, /Bucket acme-prod-exports/);
  const href = `/incidents/${target.id}`;
  const other = await context.newPage();
  await page.goto(href);
  await other.goto(href);
  await expect(page.getByText("Ouvert", { exact: true })).toBeVisible();
  await expect(other.getByText("Ouvert", { exact: true })).toBeVisible();

  await other.getByRole("button", { name: "Acknowledge" }).click();
  await expect(other.getByText("Pris en charge").first()).toBeVisible();
  // Aucun rechargement ici : c'est le flux SSE qui met l'autre onglet à jour.
  await expect(page.getByText("Pris en charge").first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole("button", { name: "Acknowledge" })).toBeDisabled();
});

test("carte des attaques : les points du scénario et l'attribution DB-IP", async ({ page }) => {
  // Régression de la 3.7 : la carte restait vide (source de démo sans région, donc sans cible).
  // night : 1 attaque depuis 192.0.2.150 (RU), 3 depuis 203.0.113.77 (VN), 2 depuis 203.0.113.42 (CN).
  const api = await apiGet<{ items: Array<{ ip: string; country: { code: string }; type: string }> }>(page, "/attacks?period=30d");
  const seen: Record<string, number> = {};
  for (const a of api.items) seen[`${a.ip} ${a.country.code} ${a.type}`] = (seen[`${a.ip} ${a.country.code} ${a.type}`] ?? 0) + 1;
  expect(seen).toEqual({
    "192.0.2.150 RU brute-force": 1,
    "203.0.113.77 VN brute-force": 3,
    "203.0.113.42 CN brute-force": 2,
  });

  await page.goto("/map");
  const panel = page.getByRole("complementary", { name: "Attaques détectées" });
  await expect(panel.getByRole("listitem")).toHaveCount(6);
  await expect(panel.getByText("203.0.113.77")).toHaveCount(3);
  await expect(panel.getByText("192.0.2.150")).toHaveCount(1);
  await expect(panel.getByText("Démo · prod-eu-west-3").first()).toBeVisible();
  await expect(page.locator("canvas").first()).toBeVisible();

  // Licence DB-IP Lite (CC BY 4.0) : l'attribution est affichée avec son lien.
  const credit = page.getByRole("link", { name: "IP Geolocation by DB-IP" });
  await expect(credit).toBeVisible();
  await expect(credit).toHaveAttribute("href", "https://db-ip.com");
  await expect(credit).toHaveAttribute("rel", /noopener/);

  // Le filtre de sévérité agit sur la liste.
  await page.getByRole("button", { name: "Critique" }).click();
  await expect(panel.getByRole("listitem")).toHaveCount(1); // seule la connexion réussie après brute force est critique
  await expect(panel.getByText("203.0.113.42")).toHaveCount(1);
});

test("action de réponse : l'aperçu dit que rien n'est exécuté", async ({ page }) => {
  const key = await byTitle(page, /Clé d'accès AWS/);
  await page.goto(`/incidents/${key.id}`);
  const bodies: string[] = [];
  page.on("request", (r) => {
    if (r.url().endsWith("/actions")) bodies.push(r.postData() ?? "");
  });
  const ip = page.getByRole("textbox", { name: "Adresse IP" });
  await expect(ip).toHaveValue("198.51.100.23");
  await page.getByRole("button", { name: "Préparer" }).nth(1).click();
  await expect(page.getByText("Aperçu, non exécuté")).toBeVisible();
  await expect(page.getByText(/Rien n'est exécuté/i).first()).toBeVisible();
  // Seuls actionId et params partent : jamais d'organisation ni de statut.
  expect(bodies).toHaveLength(1);
  expect(JSON.parse(bodies[0]!)).toEqual({ actionId: "ACTION_BLOCK_IP", params: { ip: "198.51.100.23" } });
});

test("source webhook : le secret n'est affiché qu'une seule fois", async ({ page }) => {
  await page.goto("/sources");
  await page.getByRole("button", { name: "Ajouter une source" }).click();
  await page.getByRole("button", { name: "Webhook" }).click();
  const name = `E2E ${randomBytes(3).toString("hex")}`;
  await page.getByLabel("Nom", { exact: true }).fill(name);
  await page.getByRole("button", { name: "Créer" }).click();

  const secret = await page.getByRole("textbox", { name: "Secret de signature" }).inputValue();
  expect(secret).toMatch(/^whsec_[A-Za-z0-9_-]{43}$/);
  await expect(page.getByText("Ce secret ne sera plus affiché")).toBeVisible();
  await page.getByRole("button", { name: "J'ai copié le secret" }).click();
  await expect(page.getByText(name)).toBeVisible();

  // Nulle part ensuite : ni dans la page, ni dans le stockage, ni après rechargement.
  expect(await page.content()).not.toContain(secret);
  const stored = await page.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie]);
  expect(stored[0]).toBe(0);
  expect(stored[1]).toBe(0);
  expect(String(stored[2])).not.toContain(secret);
  await page.reload();
  await expect(page.getByText(name)).toBeVisible();
  expect(await page.content()).not.toContain(secret);
});

test("déconnexion : retour à la connexion, et les pages protégées se ferment", async ({ page }) => {
  await page.goto("/settings");
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await page.waitForURL(/\/login/);
  await expect(page.getByRole("heading", { name: "Connexion" })).toBeVisible();

  await page.goto("/incidents");
  await expect(page).toHaveURL(/\/login\?next=%2Fincidents$/);
  const status = await page.evaluate(async () => (await fetch("/api/v1/me", { credentials: "same-origin" })).status);
  expect(status).toBe(401);
});
