import { env } from "cloudflare:test";
import { encodeBase64 } from "@driped/proof";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  decryptEventPayload,
  payloadKey,
  storeHostedEvent,
  storeHostedEvents
} from "../src/events.js";
import { createApiKey as generateApiKey, subjectHash } from "../src/crypto.js";
import {
  createApiKey as createKeyRecord,
  createAlert,
  createExport,
  createLog,
  createTenant,
  claimAlertEventWindow,
  destroySubjectDek,
  dueErasures,
  getErasure,
  getEvent,
  getLog,
  getWrappedDek,
  insertEvent,
  insertEvents,
  markExportReady,
  searchEvents,
  scheduleErasure,
  updateEventStatus
} from "../src/data.js";
import {
  app,
  SCHEDULED_DUE_ERASURE_QUERY_COST,
  SCHEDULED_ERASURE_QUERY_COST,
  SCHEDULED_MAINTENANCE_QUERY_RESERVE
} from "../src/index.js";
import { runScheduledRpc } from "./scheduled-rpc.js";
import type { AuditEventRow, Env } from "../src/types.js";

const now = 1_700_000_000_000;
const day = 86_400_000;

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

function testEnv(overrides: Partial<Env> = {}): Env {
  return Object.assign({}, env, {
    AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(13)),
    INGEST: { sendBatch: vi.fn(async () => undefined) },
    TEST_NOW: String(now),
    ...overrides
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

    await runScheduledRpc(secrets, now);

    const event = await getEvent(tenantId, logId, eventId, env.DB);
    expect((await getErasure(tenantId, logId, digest, env.DB))?.state).toBe("destroyed");
    expect(await env.EVENTS.get(payloadKey(tenantId, logId, eventId))).not.toBeNull();
    expect(event).toMatchObject({
      commitment: expect.stringMatching(/^[0-9a-f]{64}$/u),
      eventTs: now - 401 * day,
      logIndex: 7,
      actor: null,
      action: null,
      resource: null
    });
    expect(await getWrappedDek(tenantId, logId, digest, 0, env.DB)).toBeNull();
    expect(event).not.toBeNull();
    expect(await decryptEventPayload(secrets, event!, new Map(), now)).toEqual({ erased: true });
    for (const filter of [
      { actor: "application" },
      { action: "record.read" },
      { resource: "/records/1" }
    ]) {
      expect(await searchEvents(tenantId, logId, { ...filter, limit: 10 }, env.DB)).toEqual([]);
    }
  });

  it("processes five due erasures in one scheduled tick", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-five-due-erasures";
    await createTenant(
      tenantId,
      "five-due-erasures",
      "Five due erasures",
      "owner",
      "five-due-erasures-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Five due erasures", "hosted", 400, now, env.DB);
    const hashes = Array.from({ length: 5 }, (_, index) =>
      (index + 1).toString(16).padStart(64, "0")
    );
    for (const hash of hashes) {
      await scheduleErasure(tenantId, logId, hash, now, 0, "scheduled test", env.DB);
    }

    await runScheduledRpc(testEnv(), now);

    for (const hash of hashes) {
      await expect(getErasure(tenantId, logId, hash, env.DB)).resolves.toMatchObject({
        state: "destroyed"
      });
    }
  });

  it.each([9, 30])(
    "reserves maintenance queries while draining %i due erasures",
    async (count) => {
      const tenantId = crypto.randomUUID();
      const logId = `audit-due-erasures-${count}`;
      await createTenant(
        tenantId,
        `due-erasures-${count}`,
        "Due erasures",
        "owner",
        `due-erasures-${count}-console`,
        now,
        env.DB
      );
      await createLog(tenantId, logId, "Due erasures", "hosted", 400, now, env.DB);
      const hashes = Array.from({ length: count }, (_, index) =>
        (index + 1).toString(16).padStart(64, "0")
      );
      for (const hash of hashes) {
        await scheduleErasure(tenantId, logId, hash, now, 0, "scheduled test", env.DB);
      }

      const budget = 40;
      const perTick = Math.floor(
        (budget - SCHEDULED_MAINTENANCE_QUERY_RESERVE - SCHEDULED_DUE_ERASURE_QUERY_COST) /
          SCHEDULED_ERASURE_QUERY_COST
      );
      const expectedTicks = Math.ceil(count / perTick);
      const queryCounts: number[] = [];
      for (let tick = 0; tick < expectedTicks; tick += 1) {
        const queries: string[] = [];
        const countedDb = {
          prepare(query: string) {
            queries.push(query);
            return env.DB.prepare(query);
          },
          batch(statements: Parameters<Env["DB"]["batch"]>[0]) {
            return env.DB.batch(statements);
          },
          exec(query: string) {
            queries.push(...query.split(";").filter((statement) => statement.trim() !== ""));
            return env.DB.exec(query);
          }
        } as unknown as Env["DB"];
        await expect(
          runScheduledRpc(
            testEnv({
              DB: countedDb,
              TEST_SCHEDULED_D1_QUERY_BUDGET: String(budget)
            }),
            now + tick * 300_000
          )
        ).resolves.toBeUndefined();
        queryCounts.push(queries.length);
        expect(queries.length).toBeLessThanOrEqual(budget);
        expect(queries.some((query) => query.includes("DELETE FROM rate_limits"))).toBe(true);
        expect(queries.some((query) => query.includes("WHERE (status = 'pending' OR"))).toBe(true);
        expect(queries.some((query) => query.includes("FROM audit_exports WHERE created_at <"))).toBe(
          true
        );
        expect(
          queries.some((query) => query.includes("state = 'expired' AND cursor = 'cleanup'"))
        ).toBe(true);
        expect(queries.some((query) => query.includes("WHERE expires_at <= ?"))).toBe(true);
      }
      expect(queryCounts).toHaveLength(expectedTicks);
      for (const hash of hashes) {
        await expect(getErasure(tenantId, logId, hash, env.DB)).resolves.toMatchObject({
          state: "destroyed"
        });
      }
    }
  );

  it("clears deferred ciphertext when erasing a subject", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-deferred-erase";
    const subject = "employee@example.test";
    const eventId = crypto.randomUUID();
    const secrets = testEnv();
    await createTenant(
      tenantId,
      "deferred-erase",
      "Deferred erase",
      "owner",
      "deferred-erase-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Deferred erase", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing deferred erasure log");
    await storeHostedEvents(
      secrets,
      log,
      [
        {
          id: eventId,
          actor: "application",
          action: "record.read",
          resource: "/records/1",
          ts: now - 401 * day,
          subject
        }
      ],
      now,
      { deferPayload: true }
    );
    const before = await env.DB.prepare(
      "SELECT deferred_payload FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ?"
    )
      .bind(tenantId, logId, eventId)
      .first<{ deferred_payload: ArrayBuffer | null }>();
    expect(before?.deferred_payload).not.toBeNull();

    const digest = await subjectHash(secrets, tenantId, subject);
    expect(
      await scheduleErasure(
        tenantId,
        logId,
        digest,
        now,
        log.retentionDays,
        "subject request",
        env.DB
      )
    ).toBe(now);
    await runScheduledRpc(secrets, now);

    const after = await env.DB.prepare(
      "SELECT deferred_payload FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ?"
    )
      .bind(tenantId, logId, eventId)
      .first<{ deferred_payload: ArrayBuffer | null }>();
    expect(after?.deferred_payload).toBeNull();
  });

  it("does not destroy DEKs after a due erasure is rescheduled", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-erasure-race";
    const subject = "employee@example.test";
    const secrets = testEnv();
    await createTenant(
      tenantId,
      "erasure-race",
      "Erasure race",
      "owner",
      "erasure-race-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Erasure race", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing erasure race log");
    const digest = await subjectHash(secrets, tenantId, subject);
    await storeHostedEvent(
      secrets,
      log,
      {
        id: crypto.randomUUID(),
        actor: "service",
        action: "read",
        resource: "/before",
        ts: now - 1,
        subject
      },
      now
    );
    await scheduleErasure(tenantId, logId, digest, now, 0, "first request", env.DB);
    const selected = await dueErasures(now, 10, env.DB);
    expect(selected).toHaveLength(1);
    const [selectedErasure] = selected;
    if (selectedErasure === undefined) throw new Error("missing selected erasure");
    expect(selectedErasure).toMatchObject({ scheduledAt: now, dekGeneration: 1 });

    await storeHostedEvent(
      secrets,
      log,
      {
        id: crypto.randomUUID(),
        actor: "service",
        action: "read",
        resource: "/after",
        ts: now + 1_000,
        subject
      },
      now + 1_000
    );
    await scheduleErasure(tenantId, logId, digest, now + 1_000, 0, "rescheduled request", env.DB);
    await destroySubjectDek(selectedErasure, now, env.DB);

    expect(await getErasure(tenantId, logId, digest, env.DB)).toMatchObject({
      state: "scheduled",
      dekGeneration: 2
    });
    expect(await getWrappedDek(tenantId, logId, digest, 0, env.DB)).not.toBeNull();
    expect(await getWrappedDek(tenantId, logId, digest, 1, env.DB)).not.toBeNull();
  });

  it("returns corrupt hosted payloads as unavailable search results", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-unavailable-1234";
    const eventId = crypto.randomUUID();
    const secrets = testEnv();
    await createTenant(
      tenantId,
      "unavailable-tenant",
      "Unavailable",
      "owner",
      "unavailable-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Unavailable", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing unavailable log");
    await storeHostedEvent(
      secrets,
      log,
      { id: eventId, actor: "service", action: "read", resource: "/item", ts: now },
      now
    );
    await updateEventStatus(tenantId, logId, eventId, "integrated", 0, env.DB);
    await env.EVENTS.put(payloadKey(tenantId, logId, eventId), new Uint8Array([1, 2, 3]));
    const key = generateApiKey("live");
    await createKeyRecord(
      {
        keyId: crypto.randomUUID(),
        keyHash: key.keyHash,
        tenantId,
        logId,
        label: "search",
        scopes: ["read"],
        now
      },
      env.DB
    );
    const response = await app.request(
      `/v1/logs/${logId}/events`,
      { headers: { authorization: `Bearer ${key.key}` } },
      secrets
    );
    expect(response.status).toBe(200);
    const result = (await response.json()) as { events: Array<Record<string, unknown>> };
    expect(result.events[0]).toMatchObject({ id: eventId, unavailable: true });
    expect(result.events[0]).not.toHaveProperty("erased");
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
      dekGeneration: 0,
      status: "integrated",
      logIndex: 12,
      createdAt: now,
      expiresAt: now
    };
    const key = payloadKey(tenantId, logId, eventId);
    await insertEvent(event, env.DB);
    await env.EVENTS.put(key, new Uint8Array([1, 2, 3]));

    await runScheduledRpc(testEnv(), now);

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

  it("keeps post-schedule DEKs readable and returns mixed erased search pages", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-dek-gen-1234";
    const subject = "employee@example.test";
    const secrets = testEnv();
    await createTenant(
      tenantId,
      "dek-generation",
      "Generation",
      "owner",
      "dek-generation-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Generation", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing generation log");
    const digest = await subjectHash(secrets, tenantId, subject);
    const beforeId = crypto.randomUUID();
    await storeHostedEvent(
      secrets,
      log,
      { id: beforeId, actor: "service", action: "read", resource: "/before", ts: now, subject },
      now
    );
    await scheduleErasure(tenantId, logId, digest, now, 0, "erase", env.DB);
    const afterId = crypto.randomUUID();
    await storeHostedEvent(
      secrets,
      log,
      {
        id: afterId,
        actor: "service",
        action: "read",
        resource: "/after",
        ts: now + 1_000,
        subject
      },
      now + 1_000
    );
    await updateEventStatus(tenantId, logId, beforeId, "integrated", 0, env.DB);
    await updateEventStatus(tenantId, logId, afterId, "integrated", 1, env.DB);
    const generated = generateApiKey("live");
    await createKeyRecord(
      {
        keyId: crypto.randomUUID(),
        keyHash: generated.keyHash,
        tenantId,
        logId,
        label: "search",
        scopes: ["read"],
        now
      },
      env.DB
    );

    await runScheduledRpc(secrets, now);

    expect(await getWrappedDek(tenantId, logId, digest, 0, env.DB)).toBeNull();
    expect(await getWrappedDek(tenantId, logId, digest, 1, env.DB)).not.toBeNull();
    const response = await app.request(
      `/v1/logs/${logId}/events`,
      { headers: { authorization: `Bearer ${generated.key}` } },
      secrets
    );
    expect(response.status).toBe(200);
    const result = (await response.json()) as { events: Array<Record<string, unknown>> };
    expect(result.events).toHaveLength(2);
    expect(result.events[0]).toMatchObject({ id: beforeId, erased: true });
    expect(result.events[1]).toMatchObject({
      id: afterId,
      event: { resource: "/after" }
    });
  });

  it("runs due erasure and export cleanup despite a retention backlog", async () => {
    const tenantId = crypto.randomUUID();
    const backlogLogId = "audit-retention-backlog";
    const erasureLogId = "audit-retention-erasure";
    const exportId = crypto.randomUUID();
    const objectKey = `exports/${tenantId}/${erasureLogId}/${exportId}.zip`;
    await createTenant(
      tenantId,
      "retention-backlog",
      "Retention backlog",
      "owner",
      "retention-backlog-console",
      now,
      env.DB
    );
    await createLog(tenantId, backlogLogId, "Backlog", "hosted", 400, now, env.DB);
    await createLog(tenantId, erasureLogId, "Erasure", "hosted", 400, now, env.DB);
    const backlog = Array.from({ length: 501 }, (_, index): AuditEventRow => ({
      tenantId,
      logId: backlogLogId,
      eventId: crypto.randomUUID(),
      mode: "hosted",
      commitment: index.toString(16).padStart(64, "0"),
      eventTs: now - 1,
      actor: "service",
      action: "record.read",
      resource: `/records/${index}`,
      source: null,
      seq: null,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex: index,
      createdAt: now - 1,
      expiresAt: now
    }));
    await insertEvents(backlog, env.DB);

    const digest = "a".repeat(64);
    await insertEvent(
      {
        tenantId,
        logId: erasureLogId,
        eventId: crypto.randomUUID(),
        mode: "hosted",
        commitment: "f".repeat(64),
        eventTs: now - 1,
        actor: "subject",
        action: "record.read",
        resource: "/records/erase",
        source: null,
        seq: null,
        subjectHash: digest,
        dekGeneration: 0,
        status: "integrated",
        logIndex: 0,
        createdAt: now - 1,
        expiresAt: now + 1
      },
      env.DB
    );
    await createExport(
      exportId,
      tenantId,
      erasureLogId,
      undefined,
      undefined,
      "{}",
      now - 1,
      env.DB
    );
    await markExportReady(exportId, objectKey, env.DB);
    await env.EVENTS.put(objectKey, new Uint8Array([1]));
    await scheduleErasure(tenantId, erasureLogId, digest, now, 0, "backlog test", env.DB);
    const alertId = crypto.randomUUID();
    await createAlert(
      {
        alertId,
        tenantId,
        logId: erasureLogId,
        action: "record.read",
        perActor: false,
        threshold: 1,
        windowSeconds: 60,
        webhookUrl: "https://hooks.example.com/audit",
        encryptedSecret: new Uint8Array(32).fill(1),
        createdAt: now
      },
      env.DB
    );
    const expiredWindowTo = now - 120_000;
    await claimAlertEventWindow(
      alertId,
      "",
      expiredWindowTo - 60_000,
      expiredWindowTo,
      Math.floor(now / 1000) - 401 * 86_400,
      env.DB
    );
    await claimAlertEventWindow(alertId, "", now - 60_000, now, Math.floor(now / 1000), env.DB);

    let statements = 0;
    const budget = 40;
    const baseDb = env.DB;
    const budgetDb = {
      prepare(query: string) {
        statements += 1;
        if (statements > budget)
          throw new Error(`Scheduled D1 query budget exceeded: ${statements}`);
        return baseDb.prepare(query);
      },
      batch(batch: Parameters<Env["DB"]["batch"]>[0]) {
        statements += batch.length;
        if (statements > budget)
          throw new Error(`Scheduled D1 query budget exceeded: ${statements}`);
        return baseDb.batch(batch);
      }
    } as unknown as Env["DB"];
    const scheduledEnv = testEnv({
      DB: budgetDb,
      AUDIT_EXPORT: { send: vi.fn(async () => undefined) },
      TEST_R2_BUDGET: "strict",
      TEST_SCHEDULED_D1_QUERY_BUDGET: String(budget),
      PROOF: {
        r2Budget: async () => ({
          writesFrozen: true,
          readsFrozen: true,
          reasons: ["storage_limit"],
          storageBytes: 9_500_000_000,
          classA: 0,
          classB: 0,
          checkedAt: now
        })
      } as Env["PROOF"]
    });

    await expect(runScheduledRpc(scheduledEnv, now)).resolves.toBeUndefined();
    expect((await getErasure(tenantId, erasureLogId, digest, env.DB))?.state).toBe("destroyed");
    expect(await env.EVENTS.get(objectKey)).toBeNull();
    const remainingAlertFires = await env.DB.prepare(
      "SELECT window_to FROM alert_fires WHERE alert_id = ? ORDER BY window_to"
    )
      .bind(alertId)
      .all<{ window_to: number }>();
    expect(remainingAlertFires.results?.map((row) => row.window_to)).toEqual([now]);
    const remaining = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND actor IS NOT NULL"
    )
      .bind(tenantId, backlogLogId)
      .first<{ count: number }>();
    expect(remaining?.count).toBeGreaterThan(0);
  });

  it("drains 100 hosted expirations over bounded ticks without starving maintenance", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-retention-continuation";
    await createTenant(
      tenantId,
      "retention-continuation",
      "Retention continuation",
      "owner",
      "retention-continuation-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Retention continuation", "hosted", 400, now, env.DB);
    const events = Array.from({ length: 100 }, (_, index): AuditEventRow => ({
      tenantId,
      logId,
      eventId: `retention-event-${String(index).padStart(4, "0")}`,
      mode: "hosted",
      commitment: index.toString(16).padStart(64, "0"),
      eventTs: now - 1,
      actor: "service",
      action: "record.read",
      resource: `/records/${index}`,
      source: null,
      seq: null,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex: index,
      createdAt: now - 1,
      expiresAt: now
    }));
    await insertEvents(events, env.DB);
    await env.DB.prepare(
      "INSERT INTO rate_limits (kind, subject, window_start, count) VALUES (?, ?, ?, ?)"
    )
      .bind("scheduled-test", "old", Math.floor(now / 60_000) * 60_000 - 60_000, 1)
      .run();

    const retentionJobs: Array<{ type: "retention" }> = [];
    const send = vi.fn(async (message: { type: "retention" }) => {
      retentionJobs.push(message);
    });
    const remaining = async () =>
      (
        await env.DB.prepare(
          "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND actor IS NOT NULL"
        )
          .bind(tenantId, logId)
          .first<{ count: number }>()
      )?.count ?? 0;
    const queryCounts: number[] = [];
    for (let tick = 0; tick < 20; tick += 1) {
      let queryCount = 0;
      const countedDb = {
        prepare(query: string) {
          queryCount += 1;
          return env.DB.prepare(query);
        },
        batch(statements: Parameters<Env["DB"]["batch"]>[0]) {
          return env.DB.batch(statements);
        },
        exec(query: string) {
          queryCount += query.split(";").filter((statement) => statement.trim() !== "").length;
          return env.DB.exec(query);
        }
      } as unknown as Env["DB"];
      await runScheduledRpc(
        testEnv({
          DB: countedDb,
          AUDIT_EXPORT: { send },
          TEST_SCHEDULED_D1_QUERY_BUDGET: "40"
        }),
        now + tick * 300_000
      );
      queryCounts.push(queryCount);
      expect(queryCount).toBeLessThan(40);
      if ((await remaining()) === 0) break;
    }

    expect(await remaining()).toBe(0);
    expect(queryCounts.length).toBeGreaterThan(1);
    expect(Math.max(...queryCounts)).toBeLessThan(40);
    expect(retentionJobs.length).toBeGreaterThan(1);
    const expiredRateLimit = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM rate_limits WHERE kind = ? AND subject = ?"
    )
      .bind("scheduled-test", "old")
      .first<{ count: number }>();
    expect(expiredRateLimit?.count).toBe(0);
  });
});
