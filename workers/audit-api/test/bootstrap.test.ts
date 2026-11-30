import { env as workerEnv } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createBootstrapPlan } from "../src/bootstrap.js";
import { app } from "../src/index.js";
import type { Env } from "../src/types.js";

const baseEnv = workerEnv as unknown as Env;
const now = 1_700_000_000_000;

function requestEnv(): Env {
  const proof = Object.assign(Object.create(baseEnv.PROOF), {
    r2Budget: async () => ({
      writesFrozen: false,
      readsFrozen: false,
      reasons: [],
      storageBytes: 0,
      classA: 0,
      classB: 0,
      checkedAt: now
    })
  });
  return Object.assign(Object.create(baseEnv), {
    AUDIT_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(19))),
    ENVIRONMENT: "test",
    INGEST: { sendBatch: vi.fn(async () => undefined) },
    PROOF: proof,
    TEST_NOW: String(now),
    TEST_R2_BUDGET: "unfrozen"
  }) as Env;
}

beforeEach(async () => {
  await baseEnv.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits;"
  );
});

describe("operator bootstrap SQL", () => {
  it("seeds console-equivalent rows and authenticates append/read with its key", async () => {
    const plan = createBootstrapPlan({
      ownerUserId: "bootstrap-owner",
      tenantName: "Bootstrap tenant",
      logName: "Bootstrap log",
      keyLabel: "bootstrap-app",
      scopes: ["append", "read"],
      now
    });
    await baseEnv.DB.exec(plan.sql);

    const tenant = await baseEnv.DB.prepare(
      "SELECT tenant_id, name FROM tenants WHERE tenant_id = ?"
    )
      .bind(plan.tenantId)
      .first<{ tenant_id: string; name: string }>();
    expect(tenant).toEqual({ tenant_id: plan.tenantId, name: "Bootstrap tenant" });
    const logs = await baseEnv.DB.prepare(
      "SELECT name, mode, retention_days, test_mode FROM logs WHERE tenant_id = ? ORDER BY name"
    )
      .bind(plan.tenantId)
      .all<{ name: string; mode: string; retention_days: number; test_mode: number }>();
    expect(logs.results).toHaveLength(2);
    expect(logs.results?.find((row) => row.name === "Bootstrap log")).toEqual({
      name: "Bootstrap log",
      mode: "hosted",
      retention_days: 400,
      test_mode: 0
    });

    const body = [
      {
        id: crypto.randomUUID(),
        actor: "bootstrap-test",
        action: "bootstrap.append",
        resource: "/bootstrap",
        ts: now
      }
    ];
    const env = requestEnv();
    const append = await app.request(
      `/v1/logs/${plan.logId}/events`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${plan.key}`,
          "content-type": "application/json"
        },
        body: JSON.stringify(body)
      },
      env
    );
    expect(append.status).toBe(202);

    const read = await app.request(
      `/v1/logs/${plan.logId}/events`,
      { headers: { authorization: `Bearer ${plan.key}` } },
      env
    );
    expect(read.status).toBe(200);
    const result = (await read.json()) as {
      events: unknown[];
      nextCursor: string | null;
    };
    expect(Array.isArray(result.events)).toBe(true);

    const last = plan.key.at(-1);
    const tamperedKey = `${plan.key.slice(0, -1)}${last === "0" ? "1" : "0"}`;
    const rejected = await app.request(
      `/v1/logs/${plan.logId}/events`,
      { headers: { authorization: `Bearer ${tamperedKey}` } },
      env
    );
    expect(rejected.status).toBe(401);
  });
});
