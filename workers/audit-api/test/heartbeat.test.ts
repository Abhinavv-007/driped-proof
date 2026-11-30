import { env } from "cloudflare:test";
import { encodeBase64 } from "@driped/proof";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  createLog,
  createTenant,
  getLog,
  insertEvents,
  logStats,
  updateEventStatus
} from "../src/data.js";
import { storeHostedEvent } from "../src/events.js";
import { runScheduledRpc } from "./scheduled-rpc.js";
import type { AuditEventRow, Env } from "../src/types.js";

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

  it.each([14, 100])(
    "records an overdue heartbeat with %i events awaiting retention",
    async (count) => {
      const tenantId = crypto.randomUUID();
      const slug = `heartbeat-retention-${count}`;
      const logId = `audit-heartbeat-retention-${count}`;
      const setupEnv = Object.assign(Object.create(env), {
        AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(22)),
        INGEST: { sendBatch: vi.fn(async () => undefined) },
        TEST_NOW: String(now)
      }) as Env;
      await createTenant(
        tenantId,
        slug,
        "Heartbeat retention",
        "owner",
        `${slug}-console`,
        now,
        env.DB
      );
      await createLog(tenantId, logId, "Heartbeat retention", "hosted", 400, now, env.DB);
      const log = await getLog(tenantId, logId, env.DB);
      if (log === null) throw new Error("missing heartbeat log");
      const heartbeatEventId = crypto.randomUUID();
      await storeHostedEvent(
        setupEnv,
        log,
        {
          id: heartbeatEventId,
          actor: "audit-sdk",
          action: "audit.heartbeat",
          resource: "source/worker-1",
          source: "worker-1",
          seq: 1,
          ts: now - 16 * 60_000
        },
        now
      );
      await updateEventStatus(tenantId, logId, heartbeatEventId, "integrated", 0, env.DB);
      await insertEvents(
        Array.from({ length: count }, (_, index): AuditEventRow => ({
          tenantId,
          logId,
          eventId: crypto.randomUUID(),
          mode: "hosted",
          commitment: (index + 1).toString(16).padStart(64, "0"),
          eventTs: now - 1_000,
          actor: "service",
          action: "record.read",
          resource: `/records/${index}`,
          source: null,
          seq: null,
          subjectHash: null,
          dekGeneration: 0,
          status: "integrated",
          logIndex: index + 1,
          createdAt: now - 1_000,
          expiresAt: now
        })),
        env.DB
      );

      const queries: string[] = [];
      const baseDb = env.DB;
      const countedDb = {
        prepare(query: string) {
          queries.push(query);
          return baseDb.prepare(query);
        },
        batch(statements: Parameters<Env["DB"]["batch"]>[0]) {
          return baseDb.batch(statements);
        },
        exec(query: string) {
          queries.push(...query.split(";").filter((statement) => statement.trim() !== ""));
          return baseDb.exec(query);
        }
      } as unknown as Env["DB"];
      const scheduledEnv = Object.assign(Object.create(setupEnv), {
        DB: countedDb,
        AUDIT_EXPORT: { send: vi.fn(async () => undefined) },
        TEST_SCHEDULED_D1_QUERY_BUDGET: "40"
      }) as Env;

      await runScheduledRpc(scheduledEnv, now);

      expect(queries.length).toBeLessThanOrEqual(40);
      expect(queries.some((query) => query.includes("GROUP BY tenant_id, log_id, source"))).toBe(
        true
      );
      expect(queries.some((query) => query.includes("WHERE expires_at <= ?"))).toBe(true);
      expect(scheduledEnv.AUDIT_EXPORT.send).toHaveBeenCalledWith({ type: "retention" });
      const gap = await env.DB.prepare(
        "SELECT baseline_ts FROM heartbeat_gaps WHERE tenant_id = ? AND log_id = ? AND source = ?"
      )
        .bind(tenantId, logId, "worker-1")
        .first<{ baseline_ts: number }>();
      expect(gap?.baseline_ts).toBe(now - 16 * 60_000);
      const consoleLog = await getLog(tenantId, `${slug}-console`, env.DB);
      if (consoleLog === null) throw new Error("missing console log");
      expect((await logStats(tenantId, consoleLog.logId, env.DB)).pending).toBe(1);

      const remainingBefore = await env.DB.prepare(
        "SELECT COUNT(*) AS total FROM audit_events WHERE tenant_id = ? AND log_id = ? AND expires_at <= ?"
      )
        .bind(tenantId, logId, now)
        .first<{ total: number }>();
      expect(remainingBefore?.total).toBeGreaterThan(0);
    }
  );
});
