import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { deleteOldRateLimits, takeRateLimit } from "../src/data.js";

beforeEach(async () => {
  await env.DB.exec("DELETE FROM rate_limits;");
});

describe("Audit API rate limits", () => {
  it("uses one-minute windows and returns Retry-After seconds", async () => {
    const now = 1_700_000_000_123;
    const first = await takeRateLimit("append", "key", now, env.DB);
    const second = await takeRateLimit("append", "key", now + 1000, env.DB);
    expect(first.count).toBe(1);
    expect(first.retryAfter).toBeGreaterThan(0);
    expect(first.retryAfter).toBeLessThanOrEqual(60);
    expect(second.count).toBe(2);

    const next = await takeRateLimit("append", "key", now + 60_000, env.DB);
    expect(next.count).toBe(1);
    await deleteOldRateLimits(now + 60_000, env.DB);
    const count = await env.DB.prepare("SELECT COUNT(*) AS count FROM rate_limits").first<{
      count: number;
    }>();
    expect(count?.count).toBe(1);
  });
});
