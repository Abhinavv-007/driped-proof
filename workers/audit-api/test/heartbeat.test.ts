import { env } from "cloudflare:test";
import { encodeBase64 } from "@driped/proof";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createLog, createTenant, getLog, logStats, updateEventStatus } from "../src/data.js";
import { storeHostedEvent } from "../src/events.js";
import { runScheduledRpc } from "./scheduled-rpc.js";
import type { Env } from "../src/types.js";

const now = 1_700_000_000_000;

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("scheduled heartbeat-gap checks", () => {
  it("logs a stale source heartbeat once and clears it when the source resumes", async () => {
    const tenantId = crypto.randomUUID();
    const slug = "heartbeat-tenant";
    const logId = "audit-heartbeat-1234";
    const eventId = crypto.randomUUID();
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(21)),
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    await createTenant(tenantId, slug, "Heartbeat", "owner", `${slug}-console`, now, env.DB);
    await createLog(tenantId, logId, "Heartbeat", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing heartbeat log");
    await storeHostedEvent(
      testEnv,
      log,
      {
        id: eventId,
        actor: "audit-sdk",
        action: "audit.heartbeat",
        resource: "source/worker-1",
        source: "worker-1",
        seq: 1,
        ts: now - 16 * 60_000
      },
      now
    );
    await updateEventStatus(tenantId, logId, eventId, "integrated", 0, env.DB);

    await runScheduledRpc(testEnv, now);
    const consoleLog = await getLog(tenantId, `${slug}-console`, env.DB);
    if (consoleLog === null) throw new Error("missing console log");
    expect((await logStats(tenantId, consoleLog.logId, env.DB)).pending).toBe(1);

    await runScheduledRpc(testEnv, now + 5 * 60_000);
    expect((await logStats(tenantId, consoleLog.logId, env.DB)).pending).toBe(1);

    const resumedId = crypto.randomUUID();
    await storeHostedEvent(
      testEnv,
      log,
      {
        id: resumedId,
        actor: "audit-sdk",
        action: "audit.heartbeat",
        resource: "source/worker-1",
        source: "worker-1",
        seq: 2,
        ts: now + 6 * 60_000
      },
      now + 6 * 60_000
    );
    await updateEventStatus(tenantId, logId, resumedId, "integrated", 1, env.DB);
    await runScheduledRpc(testEnv, now + 6 * 60_000);
    expect((await logStats(tenantId, consoleLog.logId, env.DB)).pending).toBe(1);
  });
});
