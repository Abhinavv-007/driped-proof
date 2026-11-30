import {
  encodeBase64,
  formatCheckpoint,
  inclusionProof,
  leafHash,
  rootFromLeafHashes,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { processAlertJob } from "../src/alerts.js";
import { encryptAlertSecret } from "../src/crypto.js";
import { createAlert, createLog, createTenant, insertEvents, revokeAlert } from "../src/data.js";
import { consumeQueue, processQueueMessages } from "../src/queue.js";
import type { AlertRow, AlertsMessage, AuditEventRow, Env, ProofCoreClient } from "../src/types.js";
import { env } from "cloudflare:test";

const now = 1_700_000_000_000;
const seed = new Uint8Array(32).fill(9);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits;"
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function failOnceOnThirdAlertTimestampQuery(db: D1Database): D1Database {
  let timestampQueries = 0;
  let failed = false;
  return new Proxy(db, {
    get(target, property) {
      if (property === "prepare") {
        return (query: string) => {
          if (query.includes("WITH previous AS")) {
            timestampQueries += 1;
            if (!failed && timestampQueries === 3) {
              failed = true;
              throw new Error("injected alert evaluation failure");
            }
          }
          return target.prepare(query);
        };
      }
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    }
  }) as D1Database;
}

describe("durable audit alert jobs", () => {
  it("delivers every rule for a full ingest batch once across a mid-evaluation failure", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-job-batch";
    const ruleCount = 4;
    const alertIds = Array.from({ length: ruleCount }, (_, index) => `alert-job-${index}`);
    const masterKey = new Uint8Array(32).fill(7);
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(masterKey),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;

    await createTenant(
      tenantId,
      "alert-job-batch",
      "Alert jobs",
      "owner",
      "alert-job-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Alert jobs", "hosted", 400, now, env.DB);

    for (let index = 0; index < ruleCount; index += 1) {
      const alertId = alertIds[index]!;
      const alert: AlertRow = {
        alertId,
        tenantId,
        logId,
        action: "record.read",
        perActor: false,
        threshold: 1,
        windowSeconds: 60,
        webhookUrl: `https://hooks.example.com/audit/${index}`,
        encryptedSecret: await encryptAlertSecret(
          testEnv,
          tenantId,
          alertId,
          new Uint8Array(32).fill(index + 10)
        ),
        createdAt: now + index
      };
      await createAlert(alert, env.DB);
    }

    const rows: AuditEventRow[] = Array.from({ length: 100 }, (_, index) => ({
      tenantId,
      logId,
      eventId: `alert-job-event-${String(index).padStart(3, "0")}`,
      mode: "hosted",
      commitment: index.toString(16).padStart(64, "0"),
      eventTs: now,
      actor: "service",
      action: "record.read",
      resource: `/records/${index}`,
      source: "test",
      seq: index,
      subjectHash: null,
      dekGeneration: 0,
      status: "pending",
      logIndex: null,
      createdAt: now + index,
      expiresAt: now + 400 * 86_400_000
    }));
    await insertEvents(rows, env.DB);

    const queuedJobs: unknown[] = [];
    let pendingAtFirstEnqueue: number | null = null;
    const auditExportSend = vi.fn(async (message: unknown) => {
      if (
        pendingAtFirstEnqueue === null &&
        typeof message === "object" &&
        message !== null &&
        "type" in message &&
        message.type === "alerts"
      ) {
        const row = await env.DB.prepare(
          "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status = 'pending'"
        )
          .bind(tenantId, logId)
          .first<{ count: number }>();
        pendingAtFirstEnqueue = row?.count ?? 0;
      }
      queuedJobs.push(message);
    });

    const proof: ProofCoreClient = {
      r2Budget: async () => ({
        writesFrozen: false,
        readsFrozen: false,
        reasons: [],
        storageBytes: 0,
        classA: 0,
        classB: 0,
        checkedAt: Date.now()
      }),
      append: async (origin, entries) => {
        const leaves = entries.map(leafHash);
        const checkpoint = signNote(
          formatCheckpoint({
            origin,
            size: BigInt(entries.length),
            root: rootFromLeafHashes(leaves),
            extensions: []
          }),
          origin,
          seed
        );
        return entries.map((entry, index) => ({
          v: 1 as const,
          origin,
          index,
          entry: encodeBase64(entry),
          checkpoint,
          proof: inclusionProof(index, entries.length, (at) => leaves[Number(at)]!).map(
            encodeBase64
          )
        }));
      },
      receipt: async () => {
        throw new Error("unexpected receipt lookup");
      },
      verifierKey: async (origin) => verifierKeyForSeed(origin, seed),
      consistency: async () => ({ checkpoint: "", proof: [] }),
      signReadUrl: async () => ""
    };

    const testQueueEnv = Object.assign(Object.create(testEnv), {
      DB: failOnceOnThirdAlertTimestampQuery(env.DB),
      PROOF: proof,
      AUDIT_EXPORT: { send: auditExportSend }
    }) as Env;
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    const messages = rows.map(({ eventId }) => ({ tenantId, logId, eventId }));
    try {
      await processQueueMessages(testQueueEnv, messages, now);
    } catch {
      await processQueueMessages(testQueueEnv, messages, now);
    }

    const integrated = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status = 'integrated'"
    )
      .bind(tenantId, logId)
      .first<{ count: number }>();
    expect(integrated?.count).toBe(100);

    const originalJob = queuedJobs.shift();
    if (originalJob !== undefined) {
      expect(originalJob).toMatchObject({
        type: "alerts",
        tenantId,
        logId,
        eventIds: rows.map((row) => row.eventId)
      });
      const lateAlertId = "alert-created-after-enqueue";
      await createAlert(
        {
          alertId: lateAlertId,
          tenantId,
          logId,
          action: "record.read",
          perActor: false,
          threshold: 1,
          windowSeconds: 60,
          webhookUrl: "https://hooks.example.com/audit/late",
          encryptedSecret: await encryptAlertSecret(
            testEnv,
            tenantId,
            lateAlertId,
            new Uint8Array(32).fill(99)
          ),
          createdAt: now + 100
        },
        env.DB
      );
      const deliver = async (body: unknown, id: string) => {
        const message = {
          id,
          timestamp: new Date(now),
          attempts: 1,
          body,
          ack: vi.fn(),
          retry: vi.fn()
        };
        await consumeQueue(
          {
            queue: "audit-export",
            messages: [message]
          } as unknown as Parameters<typeof consumeQueue>[0],
          testQueueEnv
        );
        return message;
      };

      const failedDelivery = await deliver(originalJob, "alert-job-retry");
      expect(failedDelivery.retry).toHaveBeenCalledOnce();
      const retriedDelivery = await deliver(originalJob, "alert-job-retry-again");
      expect(retriedDelivery.ack).toHaveBeenCalledOnce();

      let continuationCount = 0;
      while (queuedJobs.length > 0 && continuationCount < 100) {
        const continuation = queuedJobs.shift();
        if (continuation === undefined) break;
        const result = await deliver(continuation, `alert-job-continuation-${continuationCount}`);
        expect(result.ack).toHaveBeenCalledOnce();
        continuationCount += 1;
      }
      expect(continuationCount).toBeGreaterThan(0);
      expect(queuedJobs).toHaveLength(0);
    }

    expect(fetchMock).toHaveBeenCalledTimes(ruleCount);
    if (originalJob !== undefined) expect(originalJob).toMatchObject({ alertIds });
    expect(pendingAtFirstEnqueue).toBe(100);
    const firedAlertIds = fetchMock.mock.calls.map(([, init]) => {
      const body = JSON.parse(String(init?.body)) as { alertId: string };
      return body.alertId;
    });
    expect(new Set(firedAlertIds).size).toBe(ruleCount);
    expect(firedAlertIds).toEqual(expect.arrayContaining(alertIds));
    expect(firedAlertIds).not.toContain("alert-created-after-enqueue");
  });

  it("resumes by the queued rule snapshot when an earlier alert is revoked", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-job-rule-cursor";
    const ruleCount = 43;
    const alertIds = Array.from(
      { length: ruleCount },
      (_, index) => `cursor-rule-${String(index).padStart(2, "0")}`
    );
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(7)),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;
    await createTenant(
      tenantId,
      "alert-rule-cursor",
      "Alert rule cursor",
      "owner",
      "alert-rule-cursor-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Alert rule cursor", "hosted", 400, now, env.DB);

    for (let index = 0; index < ruleCount; index += 1) {
      const alertId = alertIds[index]!;
      await createAlert(
        {
          alertId,
          tenantId,
          logId,
          action: "record.read",
          perActor: false,
          threshold: 1,
          windowSeconds: 60,
          webhookUrl: `https://hooks.example.com/audit/${index}`,
          encryptedSecret: await encryptAlertSecret(
            testEnv,
            tenantId,
            alertId,
            new Uint8Array(32).fill(index + 10)
          ),
          createdAt: now + index
        },
        env.DB
      );
    }

    const event: AuditEventRow = {
      tenantId,
      logId,
      eventId: "alert-rule-cursor-event",
      mode: "hosted",
      commitment: "a".repeat(64),
      eventTs: now,
      actor: "service",
      action: "record.read",
      resource: "/records/1",
      source: "test",
      seq: 1,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex: 0,
      createdAt: now,
      expiresAt: now + 400 * 86_400_000
    };
    await insertEvents([event], env.DB);

    const continuations: unknown[] = [];
    const alertEnv = Object.assign(Object.create(testEnv), {
      AUDIT_EXPORT: {
        send: vi.fn(async (message: unknown) => {
          continuations.push(message);
        })
      }
    }) as Env;
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const job = {
      type: "alerts" as const,
      tenantId,
      logId,
      eventIds: [event.eventId],
      evaluatedAt: now,
      alertIds
    };

    await processAlertJob(alertEnv, job as unknown as AlertsMessage);
    expect(fetchMock).toHaveBeenCalledTimes(31);
    expect(continuations).toHaveLength(1);
    expect(continuations[0]).toMatchObject({ eventCursor: 0, ruleCursor: 31, alertIds });
    await revokeAlert(tenantId, logId, alertIds[0]!, now + 1, env.DB);
    const continuation = continuations[0];
    if (continuation === undefined) throw new Error("missing alert continuation");
    await processAlertJob(alertEnv, continuation as AlertsMessage);

    expect(fetchMock).toHaveBeenCalledTimes(ruleCount);
    const firedAlertIds = fetchMock.mock.calls.map(([, init]) => {
      const body = JSON.parse(String(init?.body)) as { alertId: string };
      return body.alertId;
    });
    expect(firedAlertIds).toContain(alertIds[42]);
  });
});
