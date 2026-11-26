import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

export default defineConfig({
  resolve: {
    alias: {
      "@morphflag/sdk": fileURLToPath(new URL("./packages/morphflag-sdk/src/index.ts", import.meta.url)),
      "@morphflag/swarm-sim": fileURLToPath(new URL("./apps/swarm-sim/src/index.ts", import.meta.url)),
    },
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts", "packages/**/*.test.ts", "apps/**/*.test.ts"],
    testTimeout: 120_000,
    hookTimeout: 120_000,
    pool: "forks",
  },
});
