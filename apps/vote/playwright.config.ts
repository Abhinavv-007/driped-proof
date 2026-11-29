import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:4173",
    trace: "retain-on-failure",
    screenshot: "only-on-failure"
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "pnpm start:e2e-services",
      port: 8787,
      reuseExistingServer: !process.env.CI,
      timeout: 120_000
    },
    {
      command: "pnpm preview:e2e",
      port: 4173,
      reuseExistingServer: false,
      timeout: 30_000
    }
  ]
});
