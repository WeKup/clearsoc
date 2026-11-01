import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

/**
 * tailwind-merge ne connaît pas nos tokens custom : sans cette config, il prend
 * `text-body-sm` pour une couleur de texte (et supprime `text-fg`), ou `bg-tint-critical`
 * pour une couleur de fond (et supprime `bg-bg-elevated`).
 * Toute nouvelle taille de texte / image de fond / ombre custom dans tailwind.config.ts
 * doit être déclarée ici.
 */
const twMerge = extendTailwindMerge({
  extend: {
    classGroups: {
      "font-size": [
        {
          text: [
            "caption",
            "body-sm",
            "body",
            "subtitle",
            "title",
            "heading",
            "hero",
          ],
        },
      ],
      "bg-image": [{ bg: ["tint-critical", "tint-online", "tint-error"] }],
      shadow: [
        {
          shadow: [
            "glow",
            "glow-neutral",
            "button",
            "glow-critical",
            "glow-warning",
            "glow-safe",
            "glow-info",
          ],
        },
      ],
    },
  },
});

/** Concatène des classes conditionnelles et résout les conflits Tailwind. */
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}
