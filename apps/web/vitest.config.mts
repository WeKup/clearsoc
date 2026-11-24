import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

/** Tests du front (sécurité, client API, architecture) : Node, sans navigateur. */
export default defineConfig({
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
  },
});
