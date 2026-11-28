import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { verifierKeyForSeed } from "@driped/proof";
import { defineConfig } from "vitest/config";

const origin = "proof.driped.in/rights";
const logSeed = new Uint8Array(32).fill(7);

export default defineConfig({
  plugins: [
    cloudflareTest({
      additionalExports: { WitnessStore: "DurableObject" },
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: {
        compatibilityDate: "2026-08-22",
        bindings: {
          LOGS: JSON.stringify([{ origin, vkey: verifierKeyForSeed(origin, logSeed) }]),
          WITNESS_SEED: "09".repeat(32),
          WITNESS_NAME: "witness-worker.driped.in"
        }
      }
    })
  ],
  test: {
    include: ["test/worker.test.ts"]
  }
});
