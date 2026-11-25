import { expect, test, type Page } from "@playwright/test";
import { incidents, login, settle } from "./support";

/**
 * Sécurité sur la stack Docker. Le compte `hostile` (autre organisation) a reçu le scénario
 * `hostile` : balises script, attributs on*, `javascript:`, guillemets, entités, modèles
 * `${…}` et `{{…}}` dans TOUS les textes venus des sources (noms de source, dépôt, titre,
 * fichier, acteur, produit, pays). Rien ne doit s'exécuter ni devenir du balisage.
 */

const HOSTILE_ATTRIBUTES = "[onerror],[onload],[onfocus],[onclick],[onmouseover],[onanimationstart]";

async function flags(page: Page): Promise<{ xss: unknown; scripts: number; handlers: number; jsLinks: number; injected: number }> {
  return page.evaluate((attrs) => ({
    xss: (window as unknown as { __xss?: number }).__xss,
    // Next place les données de la page dans des <script> (`self.__next_f.push`), où `<` est
    // échappé : une valeur hostile peut y figurer, comme TEXTE. Un script qui la contient et qui
    // n'est pas cette charge, ou qui porte une vraie balise <script, est une injection.
    scripts: [...document.querySelectorAll("script")].filter((s) => {
      const text = s.textContent ?? "";
      return text.includes("__xss") && (!text.startsWith("self.__next_f.push") || text.includes("<script"));
    }).length,
    handlers: document.querySelectorAll(attrs).length,
    jsLinks: document.querySelectorAll('a[href^="javascript:" i], [src^="javascript:" i]').length,
    injected: document.querySelectorAll('img[src="x"], svg[onload], b[onmouseover], i[onclick]').length,
  }), HOSTILE_ATTRIBUTES);
}

test.describe("valeurs hostiles", () => {
  test("affichées comme du texte sur toutes les pages, sans rien exécuter", async ({ page }) => {
    const dialogs: string[] = [];
    page.on("dialog", async (d) => {
      dialogs.push(d.message());
      await d.dismiss();
    });
    await login(page, "hostile");

    const [incident] = await incidents(page);
    expect(incident, "le scénario hostile a produit un incident").toBeDefined();

    const paths = ["/", "/incidents", `/incidents/${incident!.id}`, "/sources", "/map", "/settings"];
    for (const path of paths) {
      await page.goto(path);
      await settle(page);
      await page.mouse.move(5, 5);
      expect(await flags(page), path).toEqual({ xss: undefined, scripts: 0, handlers: 0, jsLinks: 0, injected: 0 });
    }

    // Les valeurs hostiles sont bien là, en TEXTE (sinon le test ne prouverait rien).
    await page.goto("/sources");
    await expect(page.getByText('<img src=x onerror="window.__xss=1">acme', { exact: false }).first()).toBeVisible();
    await expect(page.getByText("</script><script>window.__xss=1</script>", { exact: false }).first()).toBeVisible();
    await page.goto(`/incidents/${incident!.id}`);
    await expect(page.getByText("javascript:window.__xss=1//.env", { exact: false }).first()).toBeVisible();
    await expect(page.getByText(/onfocus="window\.__xss=1"/).first()).toBeVisible();

    // La palette de commandes cherche dans ces textes et les affiche aussi.
    await page.keyboard.press("Control+K");
    await page.getByRole("combobox", { name: "Rechercher" }).fill("onerror");
    await page.waitForTimeout(800);
    expect(await flags(page)).toEqual({ xss: undefined, scripts: 0, handlers: 0, jsLinks: 0, injected: 0 });

    // Interactions : le focus de chaque lien visible déclencherait un `onfocus` injecté.
    await page.keyboard.press("Escape");
    for (const target of await page.getByRole("link").all()) {
      if (await target.isVisible()) await target.focus({ timeout: 2_000 });
    }
    expect(await flags(page)).toEqual({ xss: undefined, scripts: 0, handlers: 0, jsLinks: 0, injected: 0 });
    expect(dialogs).toEqual([]);
  });
});

test.describe("sans session", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  for (const path of ["/", "/incidents", "/incidents/inc-1000", "/sources", "/map", "/settings"]) {
    test(`${path} renvoie à /login`, async ({ page }) => {
      await page.goto(path);
      await expect(page).toHaveURL(/\/login(\?next=.*)?$/);
      await expect(page.getByRole("heading", { name: "Connexion" })).toBeVisible();
    });
  }

  test("l'API répond 401, jamais de donnée", async ({ request, baseURL }) => {
    for (const path of ["/api/v1/incidents", "/api/v1/attacks", "/api/v1/sources", "/api/v1/me", "/api/v1/dashboard"]) {
      const response = await request.get(`${baseURL}${path}`);
      expect(response.status(), path).toBe(401);
      expect(await response.text()).not.toMatch(/inc-\d+|AKIA/);
    }
  });

  test("le webhook sans signature est refusé (401), et l'edge refuse les autres méthodes (403)", async ({ request, baseURL }) => {
    const unsigned = await request.post(`${baseURL}/api/v1/ingest/webhook/00000000-0000-0000-0000-000000000000`, {
      data: { message: "x" },
    });
    expect(unsigned.status()).toBe(401);
    expect(await unsigned.json()).toEqual({ error: "unauthorized" });
    // L'edge ne laisse passer que le POST sur ce chemin : le reste est refusé avant l'API.
    const viaGet = await request.get(`${baseURL}/api/v1/ingest/webhook/anything`);
    expect(viaGet.status()).toBe(403);
  });
});
