import { createExecutionContext, createMessageBatch, env, getQueueResult } from "cloudflare:test";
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
  getEvent,
  getExport,
  insertEvent,
  logStats
} from "../src/data.js";
import auditWorker from "../src/index.js";
import { processQueueMessages } from "../src/queue.js";
import type { AuditEventRow, Env, ProofCoreClient, QueueMessage } from "../src/types.js";

const seed = new Uint8Array(32).fill(9);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits;"
  );
});

describe("Audit queue ingestion", () => {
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
});
