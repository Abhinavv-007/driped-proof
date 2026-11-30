import { env } from "cloudflare:test";
import {
  encodeBase64,
  formatCheckpoint,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { unzipSync } from "fflate";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  createExport,
  createLog,
  createTenant,
  expireEventMetadata,
  getErasure,
  getEvent,
  getExport,
  getWrappedDek,
  scheduleErasure,
  updateEventStatus
} from "../src/data.js";
import { subjectHash } from "../src/crypto.js";
import { verifyAuditBundleBytes } from "../../../packages/verify-cli/src/audit-bundle.js";
import { processAuditExport } from "../src/export.js";
import { payloadKey, storeHostedEvent } from "../src/events.js";
import { runScheduledRpc } from "./scheduled-rpc.js";
import { auditEntry } from "../src/queue.js";
import type { Env, ProofCoreClient } from "../src/types.js";

const now = Date.now();
const seed = new Uint8Array(32).fill(3);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("Audit payload failures", () => {
  it("exports retention-expired subject events as erased after metadata expiry", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-expired-subject";
    const exportId = crypto.randomUUID();
    const subject = "employee@example.test";
    const verifierKey = verifierKeyForSeed(`proof.driped.in/audit/${logId}`, seed);
    const testEnv = Object.assign(Object.create(env), {
      PROOF: {} as ProofCoreClient,
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(8)),
      INGEST: { sendBatch: vi.fn(async () => undefined) },
      AUDIT_EXPORT: { send: vi.fn(async () => undefined) }
    }) as Env;
    await createTenant(
      tenantId,
      "expired-subject",
      "Expired subject",
      "owner",
      "expired-subject-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Expired subject", "hosted", 400, now, env.DB);
    const log = {
      tenantId,
      logId,
      name: "Expired subject",
      mode: "hosted" as const,
      retentionDays: 400,
      testMode: false,
      createdAt: now
    };
    const expiredAtCreation = now - 401 * 86_400_000;
    const eventId = crypto.randomUUID();
    const event = {
      id: eventId,
      actor: "service",
      action: "read",
      resource: "/expired",
      ts: expiredAtCreation,
      subject
    };
    await storeHostedEvent(testEnv, log, event, expiredAtCreation);
    await updateEventStatus(tenantId, logId, eventId, "integrated", 0, env.DB);
    const stored = await getEvent(tenantId, logId, eventId, env.DB);
    if (stored === null) throw new Error("missing expired subject event");
    await env.EVENTS.delete(payloadKey(tenantId, logId, eventId));
    await expireEventMetadata(tenantId, logId, eventId, env.DB);
    expect((await getEvent(tenantId, logId, eventId, env.DB))?.subjectHash).toBeNull();

    const entry = auditEntry(stored.commitment, stored.eventTs);
    const root = rootFromLeaves([entry]);
    const checkpoint = signNote(
      formatCheckpoint({
        origin: `proof.driped.in/audit/${logId}`,
        size: 1n,
        root,
        extensions: []
      }),
      `proof.driped.in/audit/${logId}`,
      seed
    );
    await createExport(
      exportId,
      tenantId,
      logId,
      undefined,
      undefined,
      JSON.stringify({
        phase: "events",
        lastIndex: -1,
        part: 0,
        count: 0,
        maxIndex: 0,
        createdBefore: now,
        checkpoint,
        proof: [],
        verifierKey,
        size: 1,
        root: encodeBase64(root),
        manifestTo: event.ts
      }),
      now,
      env.DB
    );
    let exported = await getExport(tenantId, logId, exportId, env.DB);
    for (let attempt = 0; attempt < 10 && exported?.state === "building"; attempt += 1) {
      await processAuditExport(testEnv, { exportId });
      exported = await getExport(tenantId, logId, exportId, env.DB);
    }
    expect(exported?.state).toBe("ready");
    if (exported?.objectKey === null || exported === null) throw new Error("missing export ZIP");
    const archive = await env.EVENTS.get(exported.objectKey);
    if (archive === null) throw new Error("missing export archive object");
    const bytes = new Uint8Array(await archive.arrayBuffer());
    expect(verifyAuditBundleBytes(bytes, verifierKey)).toMatchObject({
      eventCount: 1,
      erasedEventCount: 1
    });
    const files = unzipSync(bytes);
    const part = files["parts/part-0.jsonl"];
    if (part === undefined) throw new Error("missing event part");
    const records = new TextDecoder()
      .decode(part)
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(records).toEqual([{ index: 0, erased: true }]);
  });

  it("preserves destroyed generations when a subject is scheduled for erasure again", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-repeat-erasure";
    const exportId = crypto.randomUUID();
    const subject = "employee@example.test";
    const testNow = Date.now();
    const verifierKey = verifierKeyForSeed(`proof.driped.in/audit/${logId}`, seed);
    const testEnv = Object.assign(Object.create(env), {
      PROOF: {} as ProofCoreClient,
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(9)),
      INGEST: { sendBatch: vi.fn(async () => undefined) },
      AUDIT_EXPORT: { send: vi.fn(async () => undefined) }
    }) as Env;
    await createTenant(
      tenantId,
      "repeat-erasure",
      "Repeat erasure",
      "owner",
      "repeat-erasure-console",
      testNow,
      env.DB
    );
    await createLog(tenantId, logId, "Repeat erasure", "hosted", 400, testNow, env.DB);
    const log = {
      tenantId,
      logId,
      name: "Repeat erasure",
      mode: "hosted" as const,
      retentionDays: 400,
      testMode: false,
      createdAt: testNow
    };
    const digest = await subjectHash(testEnv, tenantId, subject);
    const beforeId = crypto.randomUUID();
    await storeHostedEvent(
      testEnv,
      log,
      { id: beforeId, actor: "service", action: "read", resource: "/before", ts: testNow, subject },
      testNow
    );
    await updateEventStatus(tenantId, logId, beforeId, "integrated", 0, env.DB);
    await scheduleErasure(tenantId, logId, digest, testNow, 0, "first erasure", env.DB);
    await runScheduledRpc(testEnv, testNow);
    expect((await getErasure(tenantId, logId, digest, env.DB))?.destroyedGeneration).toBe(1);

    const afterId = crypto.randomUUID();
    await storeHostedEvent(
      testEnv,
      log,
      {
        id: afterId,
        actor: "service",
        action: "read",
        resource: "/after",
        ts: testNow + 1_000,
        subject
      },
      testNow + 1_000
    );
    await updateEventStatus(tenantId, logId, afterId, "integrated", 1, env.DB);
    await scheduleErasure(tenantId, logId, digest, testNow + 1_000, 0, "second erasure", env.DB);
    const erasure = await getErasure(tenantId, logId, digest, env.DB);
    expect(erasure).toMatchObject({ state: "scheduled", dekGeneration: 2, destroyedGeneration: 1 });
    expect(await getWrappedDek(tenantId, logId, digest, 1, env.DB)).not.toBeNull();

    const before = await getEvent(tenantId, logId, beforeId, env.DB);
    const after = await getEvent(tenantId, logId, afterId, env.DB);
    if (before === null || after === null) throw new Error("missing repeated-erasure events");
    const entries = [
      auditEntry(before.commitment, before.eventTs),
      auditEntry(after.commitment, after.eventTs)
    ];
    const root = rootFromLeaves(entries);
    const checkpoint = signNote(
      formatCheckpoint({
        origin: `proof.driped.in/audit/${logId}`,
        size: 2n,
        root,
        extensions: []
      }),
      `proof.driped.in/audit/${logId}`,
      seed
    );
    await createExport(
      exportId,
      tenantId,
      logId,
      undefined,
      undefined,
      JSON.stringify({
        phase: "events",
        lastIndex: -1,
        part: 0,
        count: 0,
        maxIndex: 1,
        createdBefore: testNow + 1_000,
        checkpoint,
        proof: [],
        verifierKey,
        size: 2,
        root: encodeBase64(root),
        manifestTo: testNow + 1_000
      }),
      testNow + 1_000,
      env.DB
    );
    let exported = await getExport(tenantId, logId, exportId, env.DB);
    for (let attempt = 0; attempt < 10 && exported?.state === "building"; attempt += 1) {
      await processAuditExport(testEnv, { exportId });
      exported = await getExport(tenantId, logId, exportId, env.DB);
    }
    expect(exported?.state).toBe("ready");
    if (exported?.objectKey === null || exported === null) throw new Error("missing export ZIP");
    const archive = await env.EVENTS.get(exported.objectKey);
    if (archive === null) throw new Error("missing export archive object");
    const bytes = new Uint8Array(await archive.arrayBuffer());
    expect(verifyAuditBundleBytes(bytes, verifierKey)).toMatchObject({
      eventCount: 2,
      erasedEventCount: 1
    });
    const part = unzipSync(bytes)["parts/part-0.jsonl"];
    if (part === undefined) throw new Error("missing event part");
    const records = new TextDecoder()
      .decode(part)
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(records).toMatchObject([
      { index: 0, erased: true },
      { index: 1, event: { resource: "/after" } }
    ]);
  });

  it("fails an export when an unexpired hosted payload cannot be decrypted", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-export-corrupt";
    const exportId = crypto.randomUUID();
    const verifierKey = verifierKeyForSeed(`proof.driped.in/audit/${logId}`, seed);
    const testEnv = Object.assign(Object.create(env), {
      PROOF: {} as ProofCoreClient,
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(8)),
      INGEST: { sendBatch: vi.fn(async () => undefined) },
      AUDIT_EXPORT: { send: vi.fn(async () => undefined) }
    }) as Env;
    await createTenant(
      tenantId,
      "corrupt-export",
      "Corrupt",
      "owner",
      "corrupt-export-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Corrupt", "hosted", 400, now, env.DB);
    const eventId = crypto.randomUUID();
    const log = {
      tenantId,
      logId,
      name: "Corrupt",
      mode: "hosted" as const,
      retentionDays: 400,
      testMode: false,
      createdAt: now
    };
    const event = {
      id: eventId,
      actor: "service",
      action: "read",
      resource: "/item",
      ts: now
    };
    const storedId = await storeHostedEvent(testEnv, log, event, now);
    await updateEventStatus(tenantId, logId, storedId, "integrated", 0, env.DB);
    await env.EVENTS.put(payloadKey(tenantId, logId, eventId), new Uint8Array([1, 2, 3]));
    const entry = auditEntry("0".repeat(64), now);
    const checkpoint = signNote(
      formatCheckpoint({
        origin: `proof.driped.in/audit/${logId}`,
        size: 1n,
        root: rootFromLeaves([entry]),
        extensions: []
      }),
      `proof.driped.in/audit/${logId}`,
      seed
    );
    await createExport(
      exportId,
      tenantId,
      logId,
      undefined,
      undefined,
      JSON.stringify({
        phase: "events",
        lastIndex: -1,
        part: 0,
        count: 0,
        maxIndex: 0,
        createdBefore: now,
        checkpoint,
        proof: [],
        verifierKey,
        size: 1,
        root: encodeBase64(rootFromLeaves([entry])),
        manifestTo: now
      }),
      now,
      env.DB
    );
    await expect(processAuditExport(testEnv, { exportId })).rejects.toThrow();
  });
});
