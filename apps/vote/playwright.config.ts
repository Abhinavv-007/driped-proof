import { defineConfig, devices } from "@playwright/test";

const previewPort = Number(process.env.PLAYWRIGHT_PREVIEW_PORT ?? 4173);

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  reporter: "list",
  use: {
    baseURL: `http://127.0.0.1:${previewPort}`,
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
      port: previewPort,
      env: { PORT: String(previewPort) },
      reuseExistingServer: !process.env.CI,
      timeout: 30_000
    }
  ]
});
