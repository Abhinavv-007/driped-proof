import { describe, expect, it } from "vitest";
import {
  buildSecurityHeaders,
  bearerToken,
  hasExactKeys,
  HttpFailure,
  integer,
  isRecord,
  objectString,
  readJson,
  safeEqual
} from "../src/index.js";

describe("shared Worker HTTP helpers", () => {
  it("validates JSON objects and exact key sets", () => {
    expect(isRecord({ value: 1 })).toBe(true);
    expect(isRecord([])).toBe(false);
    expect(hasExactKeys({ a: 1, b: 2 }, ["b", "a"])).toBe(true);
    expect(hasExactKeys({ a: 1, b: 2, c: 3 }, ["a", "b"])).toBe(false);
    expect(integer(3)).toBe(true);
    expect(integer(3.5)).toBe(false);
    expect(objectString({ name: "audit" }, "name", 10)).toBe("audit");
    expect(() => objectString({ name: "" }, "name", 10)).toThrow(HttpFailure);
  });

  it("bounds JSON bodies and parses only valid UTF-8 JSON", async () => {
    const valid = new Request("https://api.test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"ok":true}'
    });
    await expect(readJson(valid)).resolves.toEqual({ ok: true });
    const tooLarge = new Request("https://api.test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"value":"123456"}'
    });
    await expect(readJson(tooLarge, 8)).rejects.toMatchObject({
      status: 413,
      code: "body_too_large"
    });
    expect(
      bearerToken(
        new Request("https://api.test", {
          headers: { authorization: "Bearer a.b.c" }
        })
      )
    ).toBe("a.b.c");
    expect(safeEqual("same", "same")).toBe(true);
    expect(safeEqual("same", "other")).toBe(false);
  });

  it("applies shared security headers and rejects an unlisted origin", () => {
    const allowed = buildSecurityHeaders(
      new Request("https://api.test/v1/logs", { headers: { origin: "https://console.test" } }),
      new Set(["https://console.test"])
    );
    expect(allowed.allowedOrigin).toBe(true);
    expect(allowed.headers.get("access-control-allow-origin")).toBe("https://console.test");
    expect(allowed.headers.get("access-control-allow-methods")).toBe(
      "GET, POST, PUT, DELETE, OPTIONS"
    );
    expect(allowed.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(allowed.headers.get("cache-control")).toBe("no-store");

    const rejected = buildSecurityHeaders(
      new Request("https://api.test/v1/logs", { headers: { origin: "https://evil.test" } }),
      new Set(["https://console.test"])
    );
    expect(rejected.allowedOrigin).toBe(false);
    expect(rejected.headers.get("access-control-allow-origin")).toBeNull();
  });
});
