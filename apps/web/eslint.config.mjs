import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const STORAGE =
  "Aucun jeton ni donnée de session dans le stockage du navigateur : les jetons restent en cookies HttpOnly.";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    rules: {
      // XSS : tout texte venu de l'API est rendu comme du texte (decisions.md, 3.5).
      "react/no-danger": "error",
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: STORAGE },
        { name: "sessionStorage", message: STORAGE },
        { name: "indexedDB", message: STORAGE },
      ],
      "no-restricted-properties": [
        "error",
        { object: "window", property: "localStorage", message: STORAGE },
        { object: "window", property: "sessionStorage", message: STORAGE },
        { object: "window", property: "indexedDB", message: STORAGE },
      ],
    },
  },
  {
    // Les tests posent des pièges sur ces globales pour vérifier qu'elles ne sont pas lues.
    files: ["tests/**"],
    rules: { "no-restricted-globals": "off", "no-restricted-properties": "off" },
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
]);

export default eslintConfig;
