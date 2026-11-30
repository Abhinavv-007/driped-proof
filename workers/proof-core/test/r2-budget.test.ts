import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_R2_BUDGET_LIMITS,
  classifyR2Action,
  evaluateBudget,
  fetchR2Usage,
  freshBudgetState,
  r2BudgetLimits
} from "../src/r2-budget.js";

const checkedAt = Date.UTC(2026, 8, 20, 12);

describe("R2 usage budget", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("classifies deletes as free, known reads as Class B, and unknown actions as Class A", () => {
    expect(classifyR2Action("DeleteObject")).toBe("free");
    expect(classifyR2Action("DeleteObjects")).toBe("free");
    expect(classifyR2Action("GetObject")).toBe("classB");
    expect(classifyR2Action("FutureAction")).toBe("classA");
  });

  it("freezes exactly at each limit and remains unfrozen one below", () => {
    const exact = evaluateBudget(
      { storageBytes: 9_500_000_000, classA: 900_000, classB: 9_000_000, checkedAt },
      DEFAULT_R2_BUDGET_LIMITS
    );
    expect(exact).toMatchObject({ writesFrozen: true, readsFrozen: true });
    const below = evaluateBudget(
      { storageBytes: 9_499_999_999, classA: 899_999, classB: 8_999_999, checkedAt },
      DEFAULT_R2_BUDGET_LIMITS
    );
    expect(below).toMatchObject({ writesFrozen: false, readsFrozen: false });
  });

  it("clamps optional limits so configuration cannot raise a default", () => {
    expect(r2BudgetLimits({ R2_MAX_STORAGE_BYTES: "20000000000" }).storageBytes).toBe(
      9_500_000_000
    );
  });

  it("fails closed without credentials and when the last successful check is stale", () => {
    const state = evaluateBudget(
      { storageBytes: 1, classA: 1, classB: 1, checkedAt },
      DEFAULT_R2_BUDGET_LIMITS
    );
    expect(freshBudgetState(state, {}, checkedAt)).toMatchObject({
      writesFrozen: true,
      readsFrozen: true,
      reasons: ["usage_unknown"]
    });
    expect(
      freshBudgetState(
        state,
        { CF_ANALYTICS_TOKEN: "token", CF_ACCOUNT_ID: "account" },
        checkedAt + 16 * 60_000
      )
    ).toMatchObject({ writesFrozen: true, readsFrozen: true, reasons: ["usage_unknown"] });
  });

  it("sums the newest storage row per bucket and classifies operations", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
      Response.json({
        data: {
          viewer: {
            accounts: [
              {
                r2OperationsAdaptiveGroups: [
                  { sum: { requests: 3 }, dimensions: { actionType: "DeleteObject" } },
                  { sum: { requests: 7 }, dimensions: { actionType: "GetObject" } },
                  { sum: { requests: 11 }, dimensions: { actionType: "FutureAction" } }
                ],
                r2StorageAdaptiveGroups: [
                  {
                    max: { payloadSize: 10, metadataSize: 1 },
                    dimensions: { bucketName: "one", datetime: "2026-09-20T10:00:00Z" }
                  },
                  {
                    max: { payloadSize: 20, metadataSize: 2 },
                    dimensions: { bucketName: "one", datetime: "2026-09-20T11:00:00Z" }
                  },
                  {
                    max: { payloadSize: 30, metadataSize: 3 },
                    dimensions: { bucketName: "two", datetime: "2026-09-20T11:00:00Z" }
                  }
                ]
              }
            ]
          }
        }
      })
    );
    vi.stubGlobal("fetch", fetchMock);
    const usage = await fetchR2Usage(
      { CF_ANALYTICS_TOKEN: "token", CF_ACCOUNT_ID: "account" },
      checkedAt
    );
    expect(usage).toEqual({ storageBytes: 55, classA: 11, classB: 7, checkedAt });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("throws when GraphQL returns errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ errors: [{ message: "bad query" }] }))
    );
    await expect(
      fetchR2Usage({ CF_ANALYTICS_TOKEN: "token", CF_ACCOUNT_ID: "account" }, checkedAt)
    ).rejects.toThrow();
  });
});
