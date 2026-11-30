import { defineConfig, devices } from "@playwright/test";

const previewPort = Number(process.env.PLAYWRIGHT_PREVIEW_PORT ?? 4173);
const apiPort = Number(process.env.PLAYWRIGHT_API_PORT ?? 8787);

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
      port: apiPort,
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
      env: {
        PLAYWRIGHT_API_PORT: String(apiPort),
        PLAYWRIGHT_PREVIEW_PORT: String(previewPort),
        VITE_BASE_PATH: process.env.VITE_BASE_PATH ?? "/"
      }
    },
    {
      command: "pnpm preview:e2e",
      port: previewPort,
      env: {
        PORT: String(previewPort),
        VITE_BASE_PATH: process.env.VITE_BASE_PATH ?? "/"
      },
      reuseExistingServer: !process.env.CI,
      timeout: 30_000
    }
  ]
});
