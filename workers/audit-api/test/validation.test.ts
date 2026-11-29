import { describe, expect, it } from "vitest";
import { parseEventBody } from "../src/validation.js";
import { createApiKey, parseApiKey, webhookUrl } from "../src/crypto.js";

describe("Audit request validation", () => {
  it("accepts hosted and commit-only events with their separate shapes", () => {
    const hosted = parseEventBody(
      { events: [{ actor: "service", action: "read", resource: "/x", ts: 123 }] },
      "hosted"
    );
    expect(hosted).toHaveLength(1);
    expect(() => parseEventBody({ events: [{ c: "a".repeat(64), t: 123 }] }, "hosted")).toThrow();
    expect(parseEventBody({ c: "a".repeat(64), t: 123 }, "commit")).toHaveLength(1);
  });

  it("enforces batch and metadata limits", () => {
    const event = { actor: "a", action: "b", resource: "c", ts: 1 };
    expect(() =>
      parseEventBody({ events: Array.from({ length: 101 }, () => event) }, "hosted")
    ).toThrow();
    expect(() =>
      parseEventBody({ ...event, meta: { payload: "x".repeat(9000) } }, "hosted")
    ).toThrow();
  });

  it("checks API-key checksum and rejects unsafe webhook destinations", () => {
    const created = createApiKey("test");
    expect(parseApiKey(created.key)?.mode).toBe("test");
    const last = created.key.slice(-1);
    const tampered = `${created.key.slice(0, -1)}${last === "0" ? "1" : "0"}`;
    expect(parseApiKey(tampered)).toBeNull();
    expect(webhookUrl("https://example.org/hook")?.protocol).toBe("https:");
    expect(webhookUrl("http://127.0.0.1/hook")).toBeNull();
    expect(webhookUrl("https://user:pass@example.org/hook")).toBeNull();
    expect(webhookUrl("https://service.localhost/hook")).toBeNull();
    expect(webhookUrl("https://service.local/hook")).toBeNull();
    expect(webhookUrl("https://service.internal/hook")).toBeNull();
    expect(webhookUrl("https://example.org:8443/hook")).toBeNull();
  });
});
