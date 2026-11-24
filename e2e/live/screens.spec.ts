import { createHmac, randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

/**
 * Écrans branchés sur la vraie API, avec le scénario `night` déjà rejoué par le simulateur
 * (compte demo@clearsoc.example). Variables : CLEARSOC_DEMO_PASSWORD, SHOTS_DIR (captures),
 * API_URL (défaut http://localhost:8000, pour envoyer un webhook signé).
 */

const EMAIL = process.env.CLEARSOC_DEMO_EMAIL ?? "demo@clearsoc.example";
const PASSWORD = process.env.CLEARSOC_DEMO_PASSWORD ?? "";
const API_URL = process.env.API_URL ?? "http://localhost:8000";
const SHOTS = process.env.SHOTS_DIR;

test.beforeEach(async ({ page }) => {
  test.skip(!PASSWORD, "CLEARSOC_DEMO_PASSWORD manquant");
  await page.goto("/login");
  await page.getByLabel("E-mail").fill(EMAIL);
  await page.getByLabel("Mot de passe").fill(PASSWORD);
  await page.getByRole("button", { name: "Se connecter" }).click();
  await page.waitForURL((u) => u.pathname === "/");
});

/** Premier incident encore « ouvert » (les tests changent des statuts d'une exécution à l'autre). */
async function openIncident(page: Page): Promise<string> {
  await page.goto("/incidents");
  const hrefs = await page.getByRole("feed").getByRole("link").evaluateAll((a) => a.map((x) => x.getAttribute("href")!));
  for (const href of hrefs) {
    await page.goto(href);
    if (await page.getByRole("button", { name: "Acknowledge" }).isEnabled()) return href;
  }
  throw new Error("aucun incident ouvert : rejouer le scénario (--reset)");
}

async function firstIncident(page: Page): Promise<string> {
  await page.goto("/incidents");
  const href = await page.getByRole("feed").getByRole("link").first().getAttribute("href");
  return href!;
}

test("captures de chaque écran (comparaison manuelle aux références)", async ({ page }, info) => {
  test.skip(!SHOTS, "SHOTS_DIR manquant");
  const incident = await firstIncident(page);
  const screens: Array<[string, string]> = [
    ["dashboard", "/"],
    ["incidents", "/incidents"],
    ["incident", incident],
    ["sources", "/sources"],
    ["map", "/map"],
    ["settings", "/settings"],
    ["veille", "/veille"],
  ];
  for (const [name, path] of screens) {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
    await page.screenshot({ path: `${SHOTS}/${info.project.name}-${name}.png`, fullPage: true });
  }
});

test("dashboard : widget, métriques et feed viennent de l'API ; sources de démo", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Pendant que tu dormais")).toBeVisible();
  // Scénario rejoué avec --anchor last-night : tous les incidents tombent dans la nuit 23h → 8h.
  await expect(page.getByText("2 incidents critiques")).toBeVisible();
  await expect(page.getByText("5 alertes à checker")).toBeVisible();
  await expect(page.getByRole("feed", { name: "Incidents récents" }).getByRole("article").first()).toBeVisible();
  await expect(page.getByText("Incidents actifs")).toBeVisible();
  await page.goto("/sources");
  await expect(page.getByText("Démo").first()).toBeVisible();
});

test("statut : un 409 est « déjà fait », pas une erreur", async ({ page, context }) => {
  const href = await openIncident(page);
  const stale = await context.newPage();
  await page.goto(href);
  await stale.goto(href);

  await page.getByRole("button", { name: "Acknowledge" }).click();
  await expect(page.getByText("Pris en charge").first()).toBeVisible();

  // L'autre onglet n'a pas rechargé : le bouton est encore actif, le serveur répondra 409.
  await stale.getByRole("button", { name: "Acknowledge" }).click();
  await expect(stale.getByText(/Déjà fait/)).toBeVisible();
  await expect(stale.getByText("Pris en charge").first()).toBeVisible();
  await expect(stale.getByRole("alert").filter({ hasText: /pas pu/ })).toHaveCount(0);
});

test("playbook : la coche survit au rechargement", async ({ page }) => {
  const href = await firstIncident(page);
  await page.goto(href);
  const box = page.getByRole("checkbox").first();
  const before = await box.isChecked();
  await box.click();
  await expect(box).toBeChecked({ checked: !before });
  await page.waitForTimeout(500);
  await page.reload();
  await expect(page.getByRole("checkbox").first()).toBeChecked({ checked: !before });
  await page.getByRole("checkbox").first().click(); // remet l'état
});

test("actions : une cible hors de l'incident est refusée, sans erreur technique", async ({ page }) => {
  await page.goto(await firstIncident(page));
  await page.getByRole("textbox", { name: "Adresse IP" }).fill("203.0.113.7");
  await page.getByRole("button", { name: "Préparer" }).nth(1).click();
  await expect(page.getByText("Cette cible ne fait pas partie de l'incident")).toBeVisible();
});

test("actions : seul actionId et params partent, l'aperçu dit que rien n'est exécuté", async ({ page }) => {
  // Un incident dont l'IP est affichée : l'action de blocage vise cette IP.
  await page.goto("/incidents");
  const feed = page.getByRole("feed");
  const card = feed
    .getByRole("article")
    .filter({ has: page.locator("span.font-mono", { hasText: /^\d{1,3}(\.\d{1,3}){3}$/ }) })
    .first();
  await expect(card).toBeVisible();
  const ip = (await card.locator("span.font-mono", { hasText: /^\d{1,3}(\.\d{1,3}){3}$/ }).textContent())!;
  await card.getByRole("link").click();
  await page.waitForURL(/\/incidents\/inc-/);
  const bodies: string[] = [];
  page.on("request", (r) => {
    if (r.url().endsWith("/actions")) bodies.push(r.postData() ?? "");
  });
  await expect(page.getByRole("textbox", { name: "Adresse IP" })).toHaveValue(ip);
  await page.getByRole("button", { name: "Préparer" }).nth(1).click();
  await expect(page.getByText("Aperçu, non exécuté")).toBeVisible();
  expect(bodies).toHaveLength(1);
  expect(JSON.parse(bodies[0]!)).toEqual({ actionId: "ACTION_BLOCK_IP", params: { ip } });
  await expect(page.getByText(/Rien n'est exécuté/i).first()).toBeVisible();
});

test("paramètres : un interrupteur est enregistré", async ({ page }) => {
  await page.goto("/settings");
  const sw = page.getByRole("switch", { name: "Slack" });
  const before = await sw.getAttribute("aria-checked");
  await sw.click();
  await page.waitForTimeout(500);
  await page.reload();
  expect(await page.getByRole("switch", { name: "Slack" }).getAttribute("aria-checked")).not.toBe(before);
  await page.getByRole("switch", { name: "Slack" }).click();
});

test("webhook : le secret n'est affiché qu'une fois et n'est conservé nulle part", async ({ page }) => {
  await page.goto("/sources");
  await page.getByRole("button", { name: "Ajouter une source" }).click();
  await expect(page.getByRole("button", { name: /Google Cloud/ })).toBeDisabled();
  await page.getByRole("button", { name: "Webhook" }).click();
  await page.getByLabel("Nom", { exact: true }).fill(`E2E ${randomBytes(3).toString("hex")}`);
  await page.getByRole("button", { name: "Créer" }).click();
  const secret = await page.getByRole("textbox", { name: "Secret de signature" }).inputValue();
  expect(secret).toMatch(/^whsec_[A-Za-z0-9_-]{43}$/);
  await expect(page.getByText("Ce secret ne sera plus affiché")).toBeVisible();
  await page.getByRole("button", { name: "J'ai copié le secret" }).click();

  expect(await page.content()).not.toContain(secret);
  const stored = await page.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie]);
  expect(stored[0]).toBe(0);
  expect(stored[1]).toBe(0);
  expect(String(stored[2])).not.toContain(secret);
  await page.reload();
  expect(await page.content()).not.toContain(secret);
});

test("hostile : source et événement aux valeurs hostiles, rien ne s'exécute", async ({ page, request }) => {
  const dialogs: string[] = [];
  page.on("dialog", async (d) => {
    dialogs.push(d.message());
    await d.dismiss();
  });
  const hostile = `<img src=x onerror="window.__xss=1"><script>window.__xss=1</script>`;

  // Source de démo au nom hostile, créée comme le fait le simulateur (via la session du navigateur).
  const created = await page.evaluate(async (name) => {
    const csrf = decodeURIComponent(document.cookie.split("=")[1] ?? "");
    const r = await fetch("/api/v1/sources", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ service: "webhook", name, demo: true }),
    });
    return { status: r.status, body: await r.json() };
  }, hostile);
  expect([200, 201, 422]).toContain(created.status);

  if (created.status === 201) {
    const { ingestPath, secret } = created.body.webhook as { ingestPath: string; secret: string };
    const event = {
      class_uid: 2004,
      category_uid: 2,
      activity_id: 1,
      severity_id: 4,
      time: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      message: hostile,
      src_endpoint: { ip: "203.0.113.50" },
      resource: { type: "repository", name: hostile, uid: "R_hostile", visibility: "public" },
      finding: { title: hostile, types: ["secret-exposed"], credential_uid: "AKIA" + "IOSFODNN7HOSTILE" },
      metadata: { service: "github", product: hostile, original_event_id: `hostile-${randomBytes(4).toString("hex")}` },
    };
    const body = JSON.stringify(event);
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = "v1=" + createHmac("sha256", secret).update(`${ts}.${body}`).digest("hex");
    await request.post(`${API_URL}${ingestPath}`, {
      data: body,
      headers: { "Content-Type": "application/json", "X-ClearSOC-Timestamp": ts, "X-ClearSOC-Signature": sig },
    });
    await page.waitForTimeout(4000); // le temps des agents
  }

  for (const path of ["/", "/incidents", "/sources", "/map", "/settings"]) {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    expect(await page.locator("script", { hasText: "__xss" }).count()).toBe(0);
  }
  await page.keyboard.press("Control+K");
  await page.getByRole("combobox", { name: "Rechercher" }).fill("img");
  await page.waitForTimeout(800);
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  expect(dialogs).toEqual([]);
});

test("temps réel : un changement fait ailleurs apparaît sans rechargement", async ({ page, context }) => {
  const href = await openIncident(page);
  const other = await context.newPage();
  await page.goto(href);
  await other.goto(href);
  await expect(page.getByText("Ouvert", { exact: true })).toBeVisible();
  // Attend que le flux soit ouvert (chaque page garde une connexion).
  await page.waitForTimeout(1500);

  await other.getByRole("button", { name: "Acknowledge" }).click();
  await expect(other.getByText("Pris en charge").first()).toBeVisible();
  // L'autre onglet n'a pas rechargé : le flux l'a mis à jour.
  await expect(page.getByText("Pris en charge").first()).toBeVisible({ timeout: 10_000 });
  await expect(page.getByRole("button", { name: "Acknowledge" })).toBeDisabled();
});

test("temps réel : une source créée apparaît dans la liste d'un autre onglet", async ({ page, context }) => {
  await page.goto("/sources");
  const other = await context.newPage();
  await other.goto("/sources");
  await page.waitForTimeout(1500);
  const name = `Live ${randomBytes(3).toString("hex")}`;
  await other.getByRole("button", { name: "Ajouter une source" }).click();
  await other.getByRole("button", { name: "Webhook" }).click();
  await other.getByLabel("Nom", { exact: true }).fill(name);
  await other.getByRole("button", { name: "Créer" }).click();
  await expect(other.getByRole("textbox", { name: "Secret de signature" })).toBeVisible();
  await expect(page.getByText(name)).toBeVisible({ timeout: 10_000 });
});

test("session.ended : session révoquée ailleurs, retour à la connexion", async ({ page, context }) => {
  await page.goto("/incidents");
  await page.waitForTimeout(1500);
  // Déconnexion depuis un autre onglet : la session et les cookies tombent partout.
  const other = await context.newPage();
  await other.goto("/settings");
  await other.getByRole("button", { name: "Se déconnecter" }).click();
  await other.waitForURL(/\/login/);
  // Le flux de l'onglet resté ouvert se termine (au plus un heartbeat) : connexion, sans boucle.
  await page.waitForURL(/\/login/, { timeout: 40_000 });
});
