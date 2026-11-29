import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createLog, createTenant } from "../src/data.js";
import { storeHostedEvents } from "../src/events.js";
import type { Env } from "../src/types.js";

const now = 1_700_000_000_000;

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("Audit batch ingestion", () => {
  it("caches DEKs by subject and batches database and queue writes", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-batch-1234";
    await createTenant(
      tenantId,
      "batch-tenant",
      "Batch",
      "owner",
      "batch-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Batch", "hosted", 400, now, env.DB);
    const prepare = vi.fn(env.DB.prepare.bind(env.DB));
    const originalBatch = env.DB.batch.bind(env.DB);
    const batch = vi.fn(originalBatch);
    const db = Object.assign(Object.create(env.DB), { prepare, batch }) as D1Database;
    const put = vi.fn(env.EVENTS.put.bind(env.EVENTS));
    const sendBatch = vi.fn(async () => undefined);
    const testEnv = Object.assign(Object.create(env), {
      DB: db,
      EVENTS: Object.assign(Object.create(env.EVENTS), { put }),
      INGEST: { sendBatch },
      AUDIT_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(4)))
    }) as Env;
    const log = await (async () => {
      const { getLog } = await import("../src/data.js");
      const value = await getLog(tenantId, logId, db);
      if (value === null) throw new Error("missing test log");
      return value;
    })();
    const events = Array.from({ length: 100 }, (_, index) => ({
      id: crypto.randomUUID(),
      actor: "service",
      action: "read",
      resource: `/records/${index}`,
      ts: now + index,
      subject: `subject-${index % 3}`
    }));

    const ids = await storeHostedEvents(testEnv, log, events, now);

    expect(ids).toHaveLength(100);
    expect(
      prepare.mock.calls.filter(([sql]) => String(sql).includes("SELECT wrapped_dek"))
    ).toHaveLength(3);
    expect(batch).toHaveBeenCalledTimes(1);
    expect(batch.mock.calls[0]?.[0]).toHaveLength(100);
    expect(sendBatch).toHaveBeenCalledOnce();
    expect(put).toHaveBeenCalledTimes(100);
  });
});
