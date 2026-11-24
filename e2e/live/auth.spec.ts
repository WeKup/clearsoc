import { randomBytes } from "node:crypto";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";

/**
 * Authentification de bout en bout, contre la vraie API (stack locale démarrée à part :
 * voir playwright.live.config.ts). Chaque test crée son propre compte.
 */

const ACCESS = "__Host-clearsoc_access";

function account() {
  const id = randomBytes(6).toString("hex");
  return {
    name: `Test ${id}`,
    email: `e2e-${id}@example.com`,
    password: randomBytes(18).toString("base64url"),
  };
}

async function register(page: Page, who = account()) {
  await page.goto("/register");
  await page.getByLabel("Nom").fill(who.name);
  await page.getByLabel("E-mail").fill(who.email);
  await page.getByLabel("Mot de passe").fill(who.password);
  await page.getByRole("button", { name: "Créer le compte" }).click();
  await page.waitForURL((url) => url.pathname === "/");
  return who;
}

async function dropAccessCookie(context: BrowserContext) {
  const others = (await context.cookies()).filter((c) => c.name !== ACCESS);
  await context.clearCookies();
  await context.addCookies(others);
}

async function meStatus(page: Page): Promise<number> {
  return page.evaluate(async () => (await fetch("/api/v1/me", { credentials: "same-origin" })).status);
}

test("sans session, une page renvoie à la connexion", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page).toHaveURL(/\/login\?next=%2Fincidents$/);
  await expect(page.getByRole("heading", { name: "Connexion" })).toBeVisible();
});

test("inscription : 202 puis connexion enchaînée, jetons invisibles pour JavaScript", async ({ page, context }) => {
  await register(page);
  expect(await meStatus(page)).toBe(200);

  const cookies = await context.cookies();
  const byName = new Map(cookies.map((c) => [c.name, c]));
  expect(byName.get(ACCESS)?.httpOnly).toBe(true);
  expect(byName.get("__Secure-clearsoc_refresh")?.httpOnly).toBe(true);
  expect(byName.get("__Host-clearsoc_csrf")?.httpOnly).toBe(false);

  // Seul le cookie CSRF est lisible ; rien dans le stockage du navigateur.
  const visible = await page.evaluate(() => ({
    cookie: document.cookie,
    local: localStorage.length,
    session: sessionStorage.length,
  }));
  expect(visible.cookie).toMatch(/^__Host-clearsoc_csrf=[^;]+$/);
  expect(visible.local).toBe(0);
  expect(visible.session).toBe(0);
});

test("connexion : même message pour un e-mail inconnu et un mauvais mot de passe", async ({ page, browser }) => {
  const who = account();
  const other = await browser.newContext();
  await register(await other.newPage(), who);
  await other.close();

  const attempt = async (email: string, password: string) => {
    await page.goto("/login");
    await page.getByLabel("E-mail").fill(email);
    await page.getByLabel("Mot de passe").fill(password);
    await page.getByRole("button", { name: "Se connecter" }).click();
    const alert = page.locator("#login-error");
    await expect(alert).not.toBeEmpty();
    return alert.textContent();
  };
  const wrongPassword = await attempt(who.email, "pas-le-bon-mot-de-passe");
  const unknownEmail = await attempt(`inconnu-${who.email}`, "pas-le-bon-mot-de-passe");
  expect(wrongPassword).toBe(unknownEmail);
});

test("connexion puis retour à la page demandée (next validé)", async ({ page, browser }) => {
  const who = account();
  const other = await browser.newContext();
  await register(await other.newPage(), who);
  await other.close();

  await page.goto("/login?next=//evil.example");
  await page.getByLabel("E-mail").fill(who.email);
  await page.getByLabel("Mot de passe").fill(who.password);
  await page.getByRole("button", { name: "Se connecter" }).click();
  await page.waitForURL((url) => url.pathname === "/");
  expect(new URL(page.url()).host).toBe(new URL(test.info().project.use.baseURL!).host);
});

test("témoin : deux refresh simultanés sans sérialisation font tomber la session", async ({ page }) => {
  await register(page);
  const statuses = await page.evaluate(async () => {
    const csrf = decodeURIComponent(document.cookie.split("=")[1] ?? "");
    const post = () =>
      fetch("/api/v1/auth/refresh", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrf },
      }).then((r) => r.status);
    return Promise.all([post(), post()]);
  });
  expect(statuses.sort()).toEqual([204, 401]);
  expect(await meStatus(page)).toBe(401);
});

test("deux onglets qui reprennent la session en même temps : elle reste ouverte", async ({ page, context }) => {
  await register(page);
  const second = await context.newPage();
  await dropAccessCookie(context);

  // Les deux onglets passent par /resume au même moment (refresh sérialisé par Web Locks).
  await Promise.all([page.goto("/sources"), second.goto("/incidents")]);
  await Promise.all([
    page.waitForURL((url) => url.pathname === "/sources"),
    second.waitForURL((url) => url.pathname === "/incidents"),
  ]);
  expect(await meStatus(page)).toBe(200);
  expect(await meStatus(second)).toBe(200);

  // Et encore une fois : la famille de refresh n'a pas été révoquée.
  await dropAccessCookie(context);
  await Promise.all([page.goto("/"), second.goto("/map")]);
  await Promise.all([
    page.waitForURL((url) => url.pathname === "/"),
    second.waitForURL((url) => url.pathname === "/map"),
  ]);
  expect(await meStatus(second)).toBe(200);
});

test("le webhook n'est pas joignable par le front", async ({ request }) => {
  const response = await request.post("/api/v1/ingest/webhook/0b5f6a3e-6c43-4a8f-9a0e-2f3f0f1c9b11", {
    data: {},
  });
  expect(response.status()).toBe(404);
});
