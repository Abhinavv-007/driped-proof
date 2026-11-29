import { env } from "cloudflare:test";
import { encodeBase64 } from "@driped/proof";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { decryptEventPayload, payloadKey, storeHostedEvent } from "../src/events.js";
import {
  createLog,
  createTenant,
  getErasure,
  getEvent,
  getLog,
  getWrappedDek,
  insertEvent,
  scheduleErasure,
  updateEventStatus
} from "../src/data.js";
import { subjectHash } from "../src/crypto.js";
import { runScheduled } from "../src/index.js";
import type { AuditEventRow, Env } from "../src/types.js";

const now = 1_700_000_000_000;
const day = 86_400_000;

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

function testEnv(): Env {
  return Object.assign(Object.create(env), {
    AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(13)),
    INGEST: { sendBatch: vi.fn(async () => undefined) }
  }) as Env;
}

describe("Audit retention and erasure", () => {
  it("destroys an erased subject DEK while preserving payload and proof metadata", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-erase-1234";
    const subject = "employee@example.test";
    const eventId = crypto.randomUUID();
    const secrets = testEnv();
    await createTenant(
      tenantId,
      "erase-tenant",
      "Erase",
      "owner",
      "erase-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Erase", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing erasure log");
    await storeHostedEvent(
      secrets,
      log,
      {
        id: eventId,
        actor: "application",
        action: "record.read",
        resource: "/records/1",
        ts: now - 401 * day,
        subject
      },
      now
    );
    await updateEventStatus(tenantId, logId, eventId, "integrated", 7, env.DB);
    const digest = await subjectHash(secrets, tenantId, subject);
    const scheduledAt = await scheduleErasure(
      tenantId,
      logId,
      digest,
      now,
      log.retentionDays,
      "subject request",
      env.DB
    );
    expect(scheduledAt).toBe(now);

    await runScheduled(secrets, now);

    const event = await getEvent(tenantId, logId, eventId, env.DB);
    expect((await getErasure(tenantId, logId, digest, env.DB))?.state).toBe("destroyed");
    expect(await env.EVENTS.get(payloadKey(tenantId, logId, eventId))).not.toBeNull();
    expect(event?.commitment).toMatch(/^[0-9a-f]{64}$/u);
    expect(event?.logIndex).toBe(7);
    expect(await getWrappedDek(tenantId, logId, digest, env.DB)).toBeNull();
    expect(event).not.toBeNull();
    expect(await decryptEventPayload(secrets, event!)).toBeNull();
  });

  it("deletes expired R2 payloads and keeps only proof-facing event metadata", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-expire-1234";
    const eventId = crypto.randomUUID();
    await createTenant(
      tenantId,
      "expire-tenant",
      "Expire",
      "owner",
      "expire-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Expire", "hosted", 400, now, env.DB);
    const event: AuditEventRow = {
      tenantId,
      logId,
      eventId,
      mode: "hosted",
      commitment: "b".repeat(64),
      eventTs: now,
      actor: "application",
      action: "record.read",
      resource: "/records/2",
      source: "test",
      seq: 2,
      subjectHash: "c".repeat(64),
      status: "integrated",
      logIndex: 12,
      createdAt: now,
      expiresAt: now
    };
    const key = payloadKey(tenantId, logId, eventId);
    await insertEvent(event, env.DB);
    await env.EVENTS.put(key, new Uint8Array([1, 2, 3]));

    await runScheduled(testEnv(), now);

    const stored = await getEvent(tenantId, logId, eventId, env.DB);
    expect(await env.EVENTS.get(key)).toBeNull();
    expect(stored).toMatchObject({
      commitment: event.commitment,
      eventTs: event.eventTs,
      logIndex: event.logIndex,
      actor: null,
      action: null,
      resource: null,
      source: null,
      seq: null,
      subjectHash: null
    });
  });
});
