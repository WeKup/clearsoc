import { expect, type Page } from "@playwright/test";
import { readState } from "./stack";

/**
 * Connexion par le formulaire, comme un utilisateur. Une session PAR test : les cookies de
 * refresh sont à rotation, deux contextes qui en partagent un se feraient révoquer.
 * Attention à la limite de connexion (30 par minute et par adresse) : pas de boucle de logins.
 */
export async function login(page: Page, who: "demo" | "hostile" = "demo"): Promise<void> {
  const state = readState();
  await page.goto("/login");
  await page.getByLabel("E-mail").fill(who === "demo" ? state.demoEmail : state.hostileEmail);
  await page.getByLabel("Mot de passe").fill(state.password);
  await page.getByRole("button", { name: "Se connecter" }).click();
  await page.waitForURL((u) => u.pathname === "/");
}

/** Une requête de l'API avec la session du navigateur (lecture seule). */
export async function apiGet<T>(page: Page, path: string): Promise<T> {
  return page.evaluate(async (p) => {
    const r = await fetch(`/api/v1${p}`, { credentials: "same-origin" });
    if (!r.ok) throw new Error(`${p} : ${r.status}`);
    return (await r.json()) as unknown;
  }, path) as Promise<T>;
}

export interface ApiIncidentItem {
  id: string;
  title: string;
  severity: "critical" | "warning" | "info";
  status: string;
}

export async function incidents(page: Page): Promise<ApiIncidentItem[]> {
  return (await apiGet<{ items: ApiIncidentItem[] }>(page, "/incidents?limit=100")).items;
}

/** Plus aucune requête en cours, polices prêtes. */
export async function settle(page: Page): Promise<void> {
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
}

export async function expectNoHorizontalScroll(page: Page): Promise<void> {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
}
