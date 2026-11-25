import { expect, test } from "@playwright/test";
import { login } from "./support";

/**
 * Comportements que les captures ne voient pas (palette de commandes, carte des attaques), sur
 * la stack Docker. Repris de l'ancien `e2e/visual/behavior.spec.ts` (étape 2.2).
 */

test.beforeEach(async ({ page }) => {
  await login(page);
});

test.describe("palette de commandes", () => {
  test("repart de zéro à chaque ouverture", async ({ page }) => {
    const input = page.getByRole("combobox", { name: "Rechercher" });

    await page.keyboard.press("Control+K");
    await input.fill("bucket");
    await page.keyboard.press("Escape");
    await expect(input).toBeHidden();

    await page.keyboard.press("Control+K");
    await expect(input).toHaveValue("");
    await expect(input).toBeFocused();
  });

  test("la sélection revient au premier résultat quand la recherche change", async ({ page }) => {
    await page.keyboard.press("Control+K");
    const input = page.getByRole("combobox", { name: "Rechercher" });

    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await expect(page.getByRole("option").first()).toHaveAttribute("aria-selected", "false");

    await input.fill("a");
    await expect(page.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
  });

  test("trouve un incident de la démo par son titre", async ({ page }) => {
    await page.keyboard.press("Control+K");
    await page.getByRole("combobox", { name: "Rechercher" }).fill("sharp");
    await expect(page.getByRole("option", { name: /CVE-2023-4863/ })).toBeVisible();
  });
});

test.describe("carte des attaques", () => {
  test.use({ reducedMotion: "reduce" });

  test("démarre en pause avec reduced motion, et le bouton bascule", async ({ page }) => {
    await page.goto("/map");
    const resume = page.getByRole("button", { name: "Reprendre l'animation" });
    await expect(resume).toBeVisible();

    await resume.click();
    const pause = page.getByRole("button", { name: "Mettre en pause l'animation" });
    await expect(pause).toBeVisible();

    await pause.click();
    await expect(page.getByRole("button", { name: "Reprendre l'animation" })).toBeVisible();
  });
});

test.describe("carte des attaques, sans reduced motion", () => {
  test.use({ reducedMotion: "no-preference" });

  test("tourne par défaut", async ({ page }) => {
    await page.goto("/map");
    await expect(page.getByRole("button", { name: "Mettre en pause l'animation" })).toBeVisible();
  });
});
