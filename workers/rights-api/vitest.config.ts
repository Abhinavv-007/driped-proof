import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: {
        serviceBindings: {
          PROOF: async () => Response.json({ error: "test stub" }, { status: 501 })
        },
        bindings: {
          ENVIRONMENT: "test",
          FIREBASE_PROJECT_ID: "rights-test-project",
          TEST_JWKS_URL: "https://jwks.test/keys",
          ALLOWED_ORIGINS: "https://driped.in,https://www.driped.in",
          ADMIN_SECRET: "test-admin-secret"
        }
      }
    })
  ],
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 120_000
  }
});
