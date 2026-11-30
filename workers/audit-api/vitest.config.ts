import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      additionalExports: { AuditEntrypoint: "WorkerEntrypoint" },
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: {
        compatibilityDate: "2026-08-22",
        serviceBindings: {
          PROOF: async () => Response.json({ error: "test stub" }, { status: 501 })
        },
        bindings: {
          ENVIRONMENT: "test",
          TEST_R2_BUDGET: "unfrozen",
          FIREBASE_PROJECT_ID: "audit-test-project",
          TEST_JWKS_URL: "https://jwks.test/keys",
          ALLOWED_ORIGINS: "https://console.test",
          AUDIT_MASTER_KEY: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          WEBHOOK_SIGNING_SALT: "audit-test-webhook-salt"
        }
      }
    })
  ],
  test: {
    setupFiles: ["./test/setup.ts"],
    include: ["test/**/*.test.ts"],
    testTimeout: 120_000
  }
});
