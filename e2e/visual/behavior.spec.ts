import { expect, test } from "@playwright/test";

/**
 * Comportements que les captures ne voient pas, sur les composants retouchés
 * pour ESLint (react-hooks/set-state-in-effect) à l'étape 2.2.
 */

test.describe("palette de commandes", () => {
  test("repart de zéro à chaque ouverture", async ({ page }) => {
    await page.goto("/");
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
    await page.goto("/");
    await page.keyboard.press("Control+K");
    const input = page.getByRole("combobox", { name: "Rechercher" });

    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    const firstOption = page.getByRole("option").first();
    await expect(firstOption).toHaveAttribute("aria-selected", "false");

    await input.fill("a");
    await expect(page.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
  });
});

test.describe("carte des attaques", () => {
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

  test("tourne par défaut sans reduced motion", async ({ browser }) => {
    const context = await browser.newContext({ reducedMotion: "no-preference" });
    const page = await context.newPage();
    await page.goto("/map");
    await expect(page.getByRole("button", { name: "Mettre en pause l'animation" })).toBeVisible();
    await context.close();
  });
});
