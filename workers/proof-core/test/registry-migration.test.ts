import { describe, expect, it, vi } from "vitest";
import { initializeRegistryStorage } from "../src/registry.js";
import type { R2BudgetState } from "../src/r2-budget.js";

interface OriginRow {
  origin: string | null;
  visibility: "public";
  size: string;
  root: ArrayBuffer;
  updated_at: number;
  last_root_logged_size: string;
  last_cosigned_root_size: string;
  last_seen_size: string;
  last_seen_root: ArrayBuffer;
}

function cursor<T>(rows: T[]) {
  return { toArray: () => rows };
}

describe("Registry host migration", () => {
  it("removes foreign origins and alerts while preserving current rows and the R2 budget", async () => {
    const bytes = new Uint8Array(32).buffer;
    const legacyOrigin = `${["proof", "driped", "in"].join(".")}/ballot/old-test`;
    let origins: OriginRow[] = [
      {
        origin: legacyOrigin,
        visibility: "public",
        size: "1",
        root: bytes,
        updated_at: 1,
        last_root_logged_size: "0",
        last_cosigned_root_size: "0",
        last_seen_size: "1",
        last_seen_root: bytes
      },
      {
        origin: null,
        visibility: "public",
        size: "1",
        root: bytes,
        updated_at: 1,
        last_root_logged_size: "0",
        last_cosigned_root_size: "0",
        last_seen_size: "1",
        last_seen_root: bytes
      },
      {
        origin: "proof.abhnv.in/rights",
        visibility: "public",
        size: "2",
        root: bytes,
        updated_at: 2,
        last_root_logged_size: "0",
        last_cosigned_root_size: "0",
        last_seen_size: "2",
        last_seen_root: bytes
      }
    ];
    let alerts = [
      { id: 1, origin: legacyOrigin, message: "old", created_at: 1 },
      { id: 2, origin: "proof.abhnv.in/rights", message: "current", created_at: 2 }
    ];
    const budget = {
      readsFrozen: false,
      writesFrozen: false,
      reasons: [],
      storageBytes: 123,
      classA: 4,
      classB: 5,
      checkedAt: 6
    } as R2BudgetState;
    const sql = {
      exec(query: string, ...bindings: unknown[]) {
        if (query.startsWith("PRAGMA table_info")) {
          return cursor([{ name: "last_cosigned_root_size" }]);
        }
        if (query.startsWith("DELETE FROM origins")) {
          const prefix = String(bindings[0]).replace(/%$/u, "");
          origins = origins.filter((row) => row.origin?.startsWith(prefix));
          return cursor([]);
        }
        if (query.startsWith("DELETE FROM alerts")) {
          const prefix = String(bindings[0]).replace(/%$/u, "");
          alerts = alerts.filter((row) => row.origin?.startsWith(prefix));
          return cursor([]);
        }
        if (query.startsWith("SELECT * FROM origins")) {
          if (query.includes("WHERE origin LIKE")) {
            const prefix = String(bindings[0]).replace(/%$/u, "");
            return cursor(origins.filter((row) => row.origin.startsWith(prefix)));
          }
          return cursor(origins.filter((row) => row.origin === bindings[0]));
        }
        if (query.startsWith("SELECT id, origin, message, created_at FROM alerts")) {
          return cursor(alerts);
        }
        return cursor([]);
      }
    };
    const storage = {
      sql,
      get: vi.fn(async (key: string) => (key === "r2Budget" ? budget : undefined)),
      put: vi.fn(async () => undefined)
    };
    initializeRegistryStorage(storage as unknown as DurableObjectState["storage"]);

    expect(origins.map((row) => row.origin)).toEqual([
      "proof.abhnv.in/rights"
    ]);
    expect(alerts.map((row) => row.origin)).toEqual([
      "proof.abhnv.in/rights"
    ]);
    await expect(storage.get("r2Budget")).resolves.toEqual(budget);
    expect(storage.put).not.toHaveBeenCalled();
  });
});
