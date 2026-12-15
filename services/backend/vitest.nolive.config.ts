import { defineConfig } from "vitest/config";

// Infra-free subset used by the containerised `make test`: no anvil globalSetup, no Postgres.
// Only test/unit/** is pure. Everything else (api/relayer/indexer/db/e2e/history/...) needs a live
// anvil + Postgres and runs via vitest.config.ts (`make test-backend`, later the compose integration task).
export default defineConfig({
  test: {
    fileParallelism: false,
    testTimeout: 30_000,
    include: ["test/unit/**/*.test.ts"],
  },
});
