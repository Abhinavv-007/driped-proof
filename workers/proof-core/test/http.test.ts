import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { entryBundlePath, tilePath } from "@driped/proof";
import { isValidTileResourcePath } from "../src/resource-path.js";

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
    expect(traversal.status).toBe(404);
    expect(invalidOrigin.status).toBe(404);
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
