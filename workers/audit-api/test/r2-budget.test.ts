import { describe, expect, it, vi } from "vitest";
import {
  canListR2ForDeletion,
  requireR2Reads,
  requireR2Writes,
  r2Budget
} from "../src/r2-budget.js";
import type { Env } from "../src/types.js";

describe("Audit API R2 budget enforcement", () => {
  it("fails closed when the Proof Core budget RPC rejects", async () => {
    const env = {
      ENVIRONMENT: "test",
      TEST_R2_BUDGET: "strict",
      PROOF: { r2Budget: vi.fn(async () => Promise.reject(new Error("unavailable"))) }
    } as unknown as Env;
    await expect(r2Budget(env)).resolves.toMatchObject({
      writesFrozen: true,
      readsFrozen: true,
      reasons: ["usage_unknown"]
    });
  });

  it("returns quota errors with retry information before R2 access", async () => {
    const state = {
      writesFrozen: true,
      readsFrozen: true,
      reasons: ["storage_limit"],
      storageBytes: 9_500_000_000,
      classA: 0,
      classB: 0,
      checkedAt: Date.now()
    };
    const env = {
      ENVIRONMENT: "test",
      TEST_R2_BUDGET: "strict",
      PROOF: { r2Budget: async () => state }
    } as unknown as Env;
    await expect(requireR2Writes(env)).rejects.toMatchObject({
      status: 503,
      code: "storage_quota_reached",
      retryAfter: 3600
    });
    await expect(requireR2Reads(env)).rejects.toMatchObject({
      status: 503,
      code: "read_quota_reached",
      retryAfter: 3600
    });
  });

  it("allows deletion listings only below the Class A safety threshold", async () => {
    const state = {
      writesFrozen: true,
      readsFrozen: true,
      reasons: ["class_a_limit"],
      storageBytes: 0,
      classA: 989_999,
      classB: 0,
      checkedAt: Date.now()
    };
    const env = (budget: typeof state) =>
      ({
        ENVIRONMENT: "test",
        TEST_R2_BUDGET: "strict",
        PROOF: { r2Budget: async () => budget }
      }) as unknown as Env;
    expect(await canListR2ForDeletion(env(state))).toBe(true);
    expect(await canListR2ForDeletion(env({ ...state, classA: 990_000 }))).toBe(false);
    expect(
      await canListR2ForDeletion(env({ ...state, reasons: ["usage_unknown"], classA: 0 }))
    ).toBe(false);
  });
});
