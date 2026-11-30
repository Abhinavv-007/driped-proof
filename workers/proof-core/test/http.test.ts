import { exports as workerExports, env as workerEnv } from "cloudflare:workers";
import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { entryBundlePath, tilePath } from "@driped/proof";
import { isValidTileResourcePath } from "../src/resource-path.js";
import type { Env, RegistryAlert } from "../src/types.js";

const env = workerEnv as unknown as Env;
const proofCore = (
  workerExports as unknown as {
    ProofCore: { alerts(origin: string): Promise<RegistryAlert[]> };
  }
).ProofCore;

describe("proof-core HTTP surface", () => {
  it("serves security.txt with public security headers", async () => {
    const response = await SELF.fetch("https://proof.driped.in/.well-known/security.txt");
    expect(response.status).toBe(200);
    expect(response.headers.get("strict-transport-security")).toBe(
      "max-age=63072000; includeSubDomains"
    );
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("serves health checks with security headers", async () => {
    const response = await SELF.fetch("https://proof.driped.in/healthz");
    expect(response.status).toBe(200);
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await response.json()).toEqual({ ok: true });
  });

  it("rejects public write routes", async () => {
    const response = await SELF.fetch("https://proof.driped.in/rights/append", {
      method: "POST"
    });
    expect(response.status).toBe(405);
  });

  it("rejects traversal and unsupported origins", async () => {
    const traversal = await SELF.fetch("https://proof.driped.in/rights/%2e%2e/checkpoint");
    const invalidOrigin = await SELF.fetch("https://proof.driped.in/other/checkpoint");
    const invalidAppId = await SELF.fetch("https://proof.driped.in/app/invalid_id/checkpoint");
    expect(traversal.status).toBe(404);
    expect(invalidOrigin.status).toBe(404);
    expect(invalidAppId.status).toBe(404);
  });

  it("keeps private alerts out of the public route but exposes tenant-scoped RPC", async () => {
    const privateOrigin = "proof.driped.in/audit/alerts-private";
    const publicOrigin = "proof.driped.in/ballot/alerts-public";
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    await registry.addAlert(privateOrigin, "private alert");
    await registry.addAlert(publicOrigin, "public alert");

    const response = await SELF.fetch("https://proof.driped.in/alerts");
    const publicAlerts = (await response.json()) as RegistryAlert[];
    expect(publicAlerts.some((alert) => alert.origin === privateOrigin)).toBe(false);
    expect(publicAlerts.some((alert) => alert.origin === publicOrigin)).toBe(true);
    expect(await proofCore.alerts(privateOrigin)).toEqual(
      expect.arrayContaining([expect.objectContaining({ origin: privateOrigin })])
    );
  });

  it("filters private alerts before applying the public alert limit", async () => {
    const privateOrigin = "proof.driped.in/audit/alert-limit-private";
    const publicOrigin = "proof.driped.in/ballot/alert-limit-public";
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    await registry.addAlert(publicOrigin, "visible alert");
    for (let index = 0; index < 101; index += 1) {
      await registry.addAlert(privateOrigin, `private alert ${index}`);
    }

    const response = await SELF.fetch("https://proof.driped.in/alerts");
    const alerts = (await response.json()) as RegistryAlert[];
    expect(alerts.some((alert) => alert.origin === publicOrigin)).toBe(true);
    expect(alerts.some((alert) => alert.origin === privateOrigin)).toBe(false);
  });

  it("accepts every canonical partial tile width and rejects invalid widths", () => {
    for (let width = 1; width <= 255; width += 1) {
      expect(isValidTileResourcePath(tilePath(8, 17, width))).toBe(true);
      expect(isValidTileResourcePath(entryBundlePath(17, width))).toBe(true);
    }
    for (const width of ["0", "256", "007", "000", "01"]) {
      expect(isValidTileResourcePath(`tile/8/017.p/${width}`)).toBe(false);
      expect(isValidTileResourcePath(`tile/entries/017.p/${width}`)).toBe(false);
    }
  });
});
