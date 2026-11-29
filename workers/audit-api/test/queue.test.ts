import {
  createExecutionContext,
  createMessageBatch,
  env as workerEnv,
  getQueueResult
} from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  encodeBase64,
  formatCheckpoint,
  leafHash,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import {
  createExport,
  createLog,
  createTenant,
  expireEventMetadata,
  getEvent,
  getExport,
  getLog,
  insertEvent,
  insertEvents,
  logStats
} from "../src/data.js";
import auditWorker, { runScheduled } from "../src/index.js";
import { auditEntry, processQueueMessages } from "../src/queue.js";
import { payloadKey, storeCommitEvent, storeHostedEvents } from "../src/events.js";
import { r2Budget } from "../src/r2-budget.js";
import type { AuditEventRow, Env, ProofCoreClient, QueueMessage } from "../src/types.js";

const safeR2Budget = async () => ({
  writesFrozen: false,
  readsFrozen: false,
  reasons: [],
  storageBytes: 0,
  classA: 0,
  classB: 0,
  checkedAt: Date.now()
});
const env = Object.create(workerEnv) as Env;
Object.defineProperties(env, {
  ENVIRONMENT: { configurable: true, enumerable: true, value: "test", writable: true },
  TEST_R2_BUDGET: { configurable: true, enumerable: true, value: "unfrozen", writable: true },
  PROOF: {
    configurable: true,
    enumerable: true,
    writable: true,
    value: Object.assign(Object.create(workerEnv.PROOF), { r2Budget: safeR2Budget })
  }
});

const seed = new Uint8Array(32).fill(9);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits;"
  );
});

describe("Audit queue ingestion", () => {
  it("delays frozen ingest work instead of acknowledging it", async () => {
    const retry = vi.fn();
    const ack = vi.fn();
    const message = {
      id: "frozen-ingest",
      timestamp: new Date(),
      attempts: 1,
      body: { tenantId: "tenant", logId: "audit-log", eventId: "event" },
      retry,
      ack
    };
    const batch = { queue: "audit-ingest", messages: [message] } as unknown as MessageBatch;
    const testEnv = Object.assign(Object.create(env), {
      TEST_R2_BUDGET: "strict",
      PROOF: {
        r2Budget: async () => ({
          writesFrozen: true,
          readsFrozen: false,
          reasons: ["class_a_limit"],
          storageBytes: 0,
          classA: 900_000,
          classB: 0,
          checkedAt: Date.now()
        })
      }
    }) as Env;
    await auditWorker.queue(batch, testEnv, createExecutionContext());
    expect(retry).toHaveBeenCalledWith({ delaySeconds: 3600 });
    expect(ack).not.toHaveBeenCalled();
  });

  it("does not restore an expired deferred payload after cleanup races with its upload", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-deferred-expiry-race";
    const eventId = crypto.randomUUID();
    const now = Date.now();
    await createTenant(
      tenantId,
      "deferred-expiry-race",
      "Deferred expiry race",
      "owner",
      "deferred-expiry-race-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Deferred expiry race", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing deferred expiry race log");
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(5)),
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    await storeHostedEvents(
      testEnv,
      log,
      [
        {
          id: eventId,
          actor: "application",
          action: "record.read",
          resource: "/records/1",
          ts: now
        }
      ],
      now,
      { deferPayload: true }
    );

    const bucket = testEnv.EVENTS;
    const racedBucket = Object.create(bucket) as Env["EVENTS"];
    Object.defineProperties(racedBucket, {
      put: {
        value: vi.fn(async (key: string, body: Uint8Array) => {
          await bucket.delete(key);
          await env.DB.prepare(
            "UPDATE audit_events SET expires_at = ? WHERE tenant_id = ? AND log_id = ? AND event_id = ?"
          )
            .bind(now - 1, tenantId, logId, eventId)
            .run();
          await expireEventMetadata(tenantId, logId, eventId, env.DB);
          await bucket.put(key, body);
        })
      },
      delete: {
        value: vi.fn(async (key: string) => bucket.delete(key))
      }
    });
    const append = vi.fn(async () => []);
    const proof: ProofCoreClient = {
      append,
      r2Budget: safeR2Budget,
      receipt: async () => {
        throw new Error("unexpected receipt lookup");
      },
      verifierKey: async () => {
        throw new Error("unexpected verifier key lookup");
      },
      consistency: async () => ({ checkpoint: "", proof: [] }),
      signReadUrl: async () => ""
    };
    const queueEnv = Object.assign(Object.create(testEnv), {
      EVENTS: racedBucket,
      PROOF: proof
    }) as Env;
    await processQueueMessages(queueEnv, [{ tenantId, logId, eventId }], now);

    expect(append).not.toHaveBeenCalled();
    expect(await bucket.get(payloadKey(tenantId, logId, eventId))).toBeNull();
    const expired = await getEvent(tenantId, logId, eventId, env.DB);
    expect(expired).toMatchObject({
      status: "pending",
      expiresAt: now - 1,
      deferredPayload: null,
      actor: null,
      action: null,
      resource: null
    });
  });

  it("acknowledges frozen export work and cron requeues its cursor when usage clears", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-export-resume";
    const createdAt = Date.now() - 2 * 3_600_000;
    await createTenant(
      tenantId,
      "export-resume",
      "Export Resume",
      "owner",
      "export-resume-console",
      createdAt,
      env.DB
    );
    await createLog(tenantId, logId, "Export Resume", "hosted", 400, createdAt, env.DB);
    const exportId = crypto.randomUUID();
    const cursor = JSON.stringify({ phase: "events" });
    await createExport(exportId, tenantId, logId, undefined, undefined, cursor, createdAt, env.DB);

    const ack = vi.fn();
    const retry = vi.fn();
    const message = {
      id: "frozen-export",
      timestamp: new Date(),
      attempts: 1,
      body: { exportId },
      ack,
      retry
    };
    const batch = { queue: "audit-export", messages: [message] } as unknown as MessageBatch;
    const frozenEnv = Object.assign(Object.create(env), {
      TEST_R2_BUDGET: "strict",
      PROOF: {
        r2Budget: async () => ({
          writesFrozen: true,
          readsFrozen: true,
          reasons: ["usage_unknown"],
          storageBytes: 0,
          classA: 0,
          classB: 0,
          checkedAt: Date.now()
        })
      }
    }) as Env;
    await auditWorker.queue(batch, frozenEnv, createExecutionContext());
    expect(ack).toHaveBeenCalledOnce();
    expect(retry).not.toHaveBeenCalled();
    expect(await getExport(tenantId, logId, exportId, env.DB)).toMatchObject({
      state: "building",
      cursor
    });

    const send = vi.fn(async () => undefined);
    const cronEnv = Object.assign(Object.create(env), {
      TEST_R2_BUDGET: "strict",
      PROOF: { r2Budget: safeR2Budget },
      AUDIT_EXPORT: { send },
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    const cronNow = Date.now();
    await runScheduled(cronEnv, cronNow);
    await runScheduled(cronEnv, cronNow);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send).toHaveBeenCalledWith({ exportId });
    expect(await getExport(tenantId, logId, exportId, env.DB)).toMatchObject({
      state: "building",
      cursor
    });
  });

  it("returns the existing id for a duplicate commit-only commitment and second", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-commit-dupe";
    await createTenant(
      tenantId,
      "commit-dupe",
      "Duplicate",
      "owner",
      "commit-dupe-console",
      1,
      env.DB
    );
    await createLog(tenantId, logId, "Duplicate", "commit", 400, 1, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing duplicate test log");
    const testEnv = Object.assign(Object.create(env), {
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    expect(testEnv.TEST_R2_BUDGET).toBe("unfrozen");
    await expect(r2Budget(testEnv)).resolves.toMatchObject({
      writesFrozen: false,
      readsFrozen: false
    });
    const event = { c: "d".repeat(64), t: 1_000 };
    const first = await storeCommitEvent(testEnv, log, event, 2);
    const duplicate = await storeCommitEvent(testEnv, log, event, 3);
    expect(duplicate).toBe(first);
    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ?"
    )
      .bind(tenantId, logId)
      .first<{ count: number }>();
    expect(count?.count).toBe(1);
  });

  it("rejects reusing an explicit commit ID with different source metadata", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-commit-id-conflict";
    await createTenant(
      tenantId,
      "commit-id-conflict",
      "Conflict",
      "owner",
      "conflict-console",
      1,
      env.DB
    );
    await createLog(tenantId, logId, "Conflict", "commit", 400, 1, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing conflict test log");
    const testEnv = Object.assign(Object.create(env), {
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    expect(testEnv.TEST_R2_BUDGET).toBe("unfrozen");
    await expect(r2Budget(testEnv)).resolves.toMatchObject({
      writesFrozen: false,
      readsFrozen: false
    });
    await storeCommitEvent(
      testEnv,
      log,
      { id: "explicit-event", c: "d".repeat(64), t: 1_000, source: "source-a", seq: 1 },
      2
    );
    await expect(
      storeCommitEvent(
        testEnv,
        log,
        { id: "explicit-event", c: "d".repeat(64), t: 1_000, source: "source-b", seq: 1 },
        3
      )
    ).rejects.toMatchObject({ status: 409 });
  });

  it("processes a 100-message group when Proof Core repeats a commitment index", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-queue-100";
    await createTenant(tenantId, "queue-100", "Queue 100", "owner", "queue-100-console", 1, env.DB);
    await createLog(tenantId, logId, "Queue 100", "hosted", 400, 1, env.DB);
    const commitment = "e".repeat(64);
    const rows: AuditEventRow[] = Array.from({ length: 100 }, (_, index) => ({
      tenantId,
      logId,
      eventId: `queue-event-${String(index).padStart(3, "0")}`,
      mode: "hosted",
      commitment,
      eventTs: 1_000,
      actor: null,
      action: null,
      resource: null,
      source: null,
      seq: null,
      subjectHash: null,
      dekGeneration: 0,
      status: "pending",
      logIndex: null,
      createdAt: 1,
      expiresAt: 40_000_000_000
    }));
    await insertEvents(rows, env.DB);
    const origin = `proof.driped.in/audit/${logId}`;
    const receiptEntry = auditEntry(commitment, 1_000);
    const receipt = {
      v: 1 as const,
      origin,
      index: 0,
      entry: encodeBase64(receiptEntry),
      checkpoint: signNote(
        formatCheckpoint({ origin, size: 1n, root: leafHash(receiptEntry), extensions: [] }),
        origin,
        seed
      ),
      proof: []
    };
    const keyForLog = verifierKeyForSeed(origin, seed);
    const proof: ProofCoreClient = {
      append: vi.fn(async (_origin, entries) => entries.map(() => receipt)),
      r2Budget: async () => ({
        writesFrozen: false,
        readsFrozen: false,
        reasons: [],
        storageBytes: 0,
        classA: 0,
        classB: 0,
        checkedAt: Date.now()
      }),
      receipt: async () => receipt,
      verifierKey: async () => keyForLog,
      consistency: async () => ({ checkpoint: "", proof: [] }),
      signReadUrl: async () => ""
    };
    const testEnv = Object.assign(Object.create(env), {
      PROOF: proof,
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    await processQueueMessages(
      testEnv,
      rows.map(({ eventId }) => ({ tenantId, logId, eventId })),
      2
    );
    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ?"
    )
      .bind(tenantId, logId)
      .first<{ count: number }>();
    expect(count?.count).toBe(1);
    const stored = await env.DB.prepare(
      "SELECT status, log_index FROM audit_events WHERE tenant_id = ? AND log_id = ?"
    )
      .bind(tenantId, logId)
      .first<{ status: string; log_index: number }>();
    expect(stored).toEqual({ status: "integrated", log_index: 0 });
  });

  it("appends entries and persists the verified receipt index", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-queue-1234";
    await createTenant(
      tenantId,
      "queue-tenant",
      "Queue",
      "owner",
      "queue-tenant-console",
      1,
      env.DB
    );
    await createLog(tenantId, logId, "Queue", "commit", 400, 1, env.DB);
    const row: AuditEventRow = {
      tenantId,
      logId,
      eventId: crypto.randomUUID(),
      mode: "commit",
      commitment: "a".repeat(64),
      eventTs: 1000,
      actor: null,
      action: null,
      resource: null,
      source: null,
      seq: null,
      subjectHash: null,
      dekGeneration: 0,
      status: "pending",
      logIndex: null,
      createdAt: 1,
      expiresAt: 40_000_000_000
    };
    await insertEvent(row, env.DB);
    let receipt: {
      v: 1;
      origin: string;
      index: number;
      entry: string;
      checkpoint: string;
      proof: string[];
    } | null = null;
    const keyForLog = verifierKeyForSeed(`proof.driped.in/audit/${logId}`, seed);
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
        const entry = entries[0];
        if (entry === undefined) throw new Error("missing test entry");
        const root = leafHash(entry);
        const checkpoint = signNote(
          formatCheckpoint({ origin, size: 1n, root, extensions: [] }),
          origin,
          seed
        );
        const generatedReceipt = {
          v: 1,
          origin,
          index: 0,
          entry: encodeBase64(entry),
          checkpoint,
          proof: []
        };
        receipt = generatedReceipt;
        return [generatedReceipt];
      },
      receipt: async () => {
        if (!receipt) throw new Error("missing test receipt");
        return receipt;
      },
      verifierKey: async () => keyForLog,
      consistency: async () => ({ checkpoint: "", proof: [] }),
      signReadUrl: async () => ""
    };
    const testEnv = Object.assign(Object.create(env), {
      PROOF: proof,
      INGEST: { sendBatch: vi.fn(async () => undefined) }
    }) as Env;
    const message: QueueMessage = { tenantId, logId, eventId: row.eventId };
    await processQueueMessages(testEnv, [message], 2);
    const stored = await getEvent(tenantId, logId, row.eventId, env.DB);
    expect(stored?.status).toBe("integrated");
    expect(stored?.logIndex).toBe(0);
  });

  it("surfaces messages moved to the dead-letter queue in console stats", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-dlq-12345";
    await createTenant(tenantId, "dlq-tenant", "DLQ", "owner", "dlq-tenant-console", 1, env.DB);
    await createLog(tenantId, logId, "DLQ", "commit", 400, 1, env.DB);
    const batch = createMessageBatch("audit-ingest-dlq", [
      {
        id: "dead-letter-1",
        timestamp: new Date(1),
        attempts: 1,
        body: { tenantId, logId, eventId: crypto.randomUUID() }
      }
    ]);
    const context = createExecutionContext();
    await auditWorker.queue(batch, env as unknown as Env, context);
    const result = await getQueueResult(batch, context);
    expect(result.explicitAcks).toEqual(["dead-letter-1"]);
    expect(await logStats(tenantId, logId, env.DB)).toMatchObject({ deadLetters: 1 });
  });

  it("marks exports failed when their messages reach the dead-letter queue", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-export-dlq-1234";
    const exportId = crypto.randomUUID();
    await createTenant(
      tenantId,
      "export-dlq-tenant",
      "Export DLQ",
      "owner",
      "export-dlq-console",
      1,
      env.DB
    );
    await createLog(tenantId, logId, "Export DLQ", "commit", 400, 1, env.DB);
    await createExport(exportId, tenantId, logId, undefined, undefined, null, 1, env.DB);
    const batch = createMessageBatch("audit-export-dlq", [
      {
        id: "export-dead-letter-1",
        timestamp: new Date(1),
        attempts: 1,
        body: { exportId }
      }
    ]);
    const context = createExecutionContext();
    await auditWorker.queue(batch, env as unknown as Env, context);
    const result = await getQueueResult(batch, context);
    expect(result.explicitAcks).toEqual(["export-dead-letter-1"]);
    expect((await getExport(tenantId, logId, exportId, env.DB))?.state).toBe("failed");
  });

  it("acks and drops alert jobs that reach the dead-letter queue", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-dlq-1234";
    const send = vi.fn(async () => undefined);
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_EXPORT: { send }
    }) as Env;
    const logError = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const batch = createMessageBatch("audit-export-dlq", [
      {
        id: "alert-dead-letter-1",
        timestamp: new Date(1),
        attempts: 3,
        body: {
          type: "alerts",
          tenantId,
          logId,
          eventIds: [crypto.randomUUID(), crypto.randomUUID()],
          evaluatedAt: Date.now()
        }
      }
    ]);
    const context = createExecutionContext();
    await auditWorker.queue(batch, testEnv, context);
    const result = await getQueueResult(batch, context);
    expect(result.explicitAcks).toEqual(["alert-dead-letter-1"]);
    expect(send).not.toHaveBeenCalled();
    expect(logError).toHaveBeenCalledWith({
      event: "alert_job_dropped",
      tenantId,
      logId,
      eventCount: 2
    });
    logError.mockRestore();
  });
});
