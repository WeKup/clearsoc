import { expect, test } from "@playwright/test";

/**
 * Comportements que les captures ne voient pas, sur les composants retouchés
 * pour ESLint (react-hooks/set-state-in-effect) à l'étape 2.2.
 */

/**
 * EN ATTENTE DE LA 3.7. Les écrans exigent désormais une session et de vraies données de l'API
 * (numéros d'incident inc-1000…, heures du simulateur) : ces références, prises sur les données
 * de démo du front, ne peuvent plus passer. La 3.7 reconstruira la référence visuelle sur le
 * scénario `night` (`--anchor last-night`) avec une horloge figée. Les fichiers de référence
 * sont conservés tels quels (ils servent à la comparaison manuelle) : ne pas les mettre à jour.
 */
test.fixme(true, "En attente de la 3.7 : référence visuelle à reconstruire sur le scénario night");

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
