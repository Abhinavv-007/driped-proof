import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      additionalExports: { ProofCore: "WorkerEntrypoint" },
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: {
        compatibilityDate: "2026-08-22",
        bindings: {
          LOG_MASTER_SEED: "0000000000000000000000000000000000000000000000000000000000000000",
          ROOT_SEED: "1111111111111111111111111111111111111111111111111111111111111111",
          READ_TOKEN_KEY: "2222222222222222222222222222222222222222222222222222222222222222",
          ENVIRONMENT: "test",
          TEST_FAULT: "after-r2-writes,registry-update",
          TEST_MAX_BATCH_ENTRIES: "4",
          TEST_MAX_BATCH_ORIGIN: "proof.driped.in/ballot/second-batch-test",
          WITNESSES: "[]"
        }
      }
    })
  ],
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/cli.integration.test.ts"]
  }
});
