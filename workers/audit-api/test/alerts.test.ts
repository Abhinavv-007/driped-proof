import { env } from "cloudflare:test";
import { encodeBase64, encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { evaluateAlerts, processAlertJob } from "../src/alerts.js";
import { encryptAlertSecret } from "../src/crypto.js";
import {
  createAlert,
  createLog,
  createTenant,
  insertEvent,
  insertEvents,
  pruneAlertFires
} from "../src/data.js";
import type { AlertRow, AlertsMessage, AuditEventRow, Env } from "../src/types.js";

const now = 1_700_000_000_000;
const encoder = new TextEncoder();

async function createDedupeFixture(logId: string) {
  const tenantId = crypto.randomUUID();
  const testEnv = Object.assign(Object.create(env), {
    AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(7)),
    WEBHOOK_SIGNING_SALT: "test-webhook-salt"
  }) as Env;
  await createTenant(
    tenantId,
    `alert-dedupe-${logId}`,
    "Alert dedupe",
    "owner",
    `alert-dedupe-${logId}-console`,
    now,
    env.DB
  );
  await createLog(tenantId, logId, "Alert dedupe", "hosted", 400, now, env.DB);
  return { tenantId, logId, testEnv };
}

async function createDedupeAlert(
  tenantId: string,
  logId: string,
  testEnv: Env,
  config: Pick<AlertRow, "alertId" | "action" | "perActor" | "threshold" | "windowSeconds">
): Promise<void> {
  await createAlert(
    {
      ...config,
      tenantId,
      logId,
      webhookUrl: `https://hooks.example.com/audit/${config.alertId}`,
      encryptedSecret: await encryptAlertSecret(
        testEnv,
        tenantId,
        config.alertId,
        new Uint8Array(32).fill(13)
      ),
      createdAt: now
    },
    env.DB
  );
}

function dedupeEvent(
  tenantId: string,
  logId: string,
  eventId: string,
  eventTs: number,
  action: string,
  actor: string,
  logIndex: number
): AuditEventRow {
  return {
    tenantId,
    logId,
    eventId,
    mode: "hosted",
    commitment: "a".repeat(64),
    eventTs,
    actor,
    action,
    resource: `/${eventId}`,
    source: "test",
    seq: logIndex,
    subjectHash: null,
    dekGeneration: 0,
    status: "integrated",
    logIndex,
    createdAt: eventTs,
    expiresAt: eventTs + 400 * 86_400_000
  };
}

async function evaluateAlertJob(
  testEnv: Env,
  tenantId: string,
  logId: string,
  alertIds: string[],
  eventIds: string[],
  evaluatedAt: number
): Promise<void> {
  await processAlertJob(testEnv, {
    type: "alerts",
    tenantId,
    logId,
    alertIds,
    eventIds,
    evaluatedAt
  } as unknown as AlertsMessage);
}

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Audit webhook alerts", () => {
  it("fires once per window with the documented HMAC signature", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-1234";
    const alertId = crypto.randomUUID();
    const masterKey = new Uint8Array(32).fill(7);
    const secret = new Uint8Array(32).fill(11);
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(masterKey),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;
    await createTenant(
      tenantId,
      "alert-tenant",
      "Alerts",
      "owner",
      "alert-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Alerts", "hosted", 400, now, env.DB);
    const alert: AlertRow = {
      alertId,
      tenantId,
      logId,
      action: "record.read",
      perActor: true,
      threshold: 1,
      windowSeconds: 60,
      webhookUrl: "https://hooks.example.com/audit",
      encryptedSecret: await encryptAlertSecret(testEnv, tenantId, alertId, secret),
      createdAt: now
    };
    await createAlert(alert, env.DB);
    const event: AuditEventRow = {
      tenantId,
      logId,
      eventId: crypto.randomUUID(),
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
      logIndex: 1,
      createdAt: now,
      expiresAt: now + 400 * 86_400_000
    };
    await insertEvent(event, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlerts(testEnv, event, now);
    await evaluateAlerts(testEnv, event, now);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit | undefined;
    const headers = request?.headers as Record<string, string> | undefined;
    const signature = headers?.["x-driped-signature"] ?? "";
    const [timestamp, supplied] = signature.split(",");
    const body = String(request?.body ?? "");
    const expected = encodeHex(
      hmac(sha256, secret, encoder.encode(`${timestamp?.slice(2)}.${body}`))
    );
    expect(timestamp).toBe(`t=${Math.floor(now / 1000)}`);
    expect(supplied).toBe(`v1=${expected}`);
    expect(request?.redirect).toBe("manual");
  });

  it("does not count an earlier-arriving event after a late event's window end", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-out-of-order";
    const alertId = crypto.randomUUID();
    const secret = new Uint8Array(32).fill(13);
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(7)),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;
    await createTenant(
      tenantId,
      "alert-out-of-order-tenant",
      "Out of order alerts",
      "owner",
      "alert-out-of-order-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Out of order alerts", "hosted", 400, now, env.DB);
    const alert: AlertRow = {
      alertId,
      tenantId,
      logId,
      action: "record.read",
      perActor: false,
      threshold: 2,
      windowSeconds: 10,
      webhookUrl: "https://hooks.example.com/audit",
      encryptedSecret: await encryptAlertSecret(testEnv, tenantId, alertId, secret),
      createdAt: now
    };
    await createAlert(alert, env.DB);
    const futureEvent: AuditEventRow = {
      tenantId,
      logId,
      eventId: crypto.randomUUID(),
      mode: "hosted",
      commitment: "b".repeat(64),
      eventTs: now + 11_000,
      actor: "service",
      action: "record.read",
      resource: "/records/future",
      source: "test",
      seq: 2,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex: 2,
      createdAt: now + 11_000,
      expiresAt: now + 400 * 86_400_000
    };
    const lateEvent: AuditEventRow = {
      ...futureEvent,
      eventId: crypto.randomUUID(),
      commitment: "c".repeat(64),
      eventTs: now,
      resource: "/records/late",
      seq: 1,
      logIndex: 1,
      createdAt: now
    };
    await insertEvent(futureEvent, env.DB);
    await insertEvent(lateEvent, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlerts(testEnv, lateEvent, now);

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("fires for late-event windows, rejects windows wider than W, and deduplicates replay", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-late-window";
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(7)),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;
    await createTenant(
      tenantId,
      "late-alert",
      "Late alert",
      "owner",
      "late-alert-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Late alert", "hosted", 400, now, env.DB);

    for (const [action, threshold] of [
      ["record.read", 2],
      ["record.spread", 3]
    ] as const) {
      const alertId = crypto.randomUUID();
      await createAlert(
        {
          alertId,
          tenantId,
          logId,
          action,
          perActor: false,
          threshold,
          windowSeconds: 10,
          webhookUrl: "https://hooks.example.com/audit",
          encryptedSecret: await encryptAlertSecret(
            testEnv,
            tenantId,
            alertId,
            new Uint8Array(32).fill(13)
          ),
          createdAt: now
        },
        env.DB
      );
    }
    const event = (eventTs: number, action: string, logIndex: number): AuditEventRow => ({
      tenantId,
      logId,
      eventId: crypto.randomUUID(),
      mode: "hosted",
      commitment: logIndex.toString(16).padStart(64, "0"),
      eventTs,
      actor: "service",
      action,
      resource: `/records/${logIndex}`,
      source: "test",
      seq: logIndex,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex,
      createdAt: now,
      expiresAt: now + 400 * 86_400_000
    });
    const laterRead = event(now + 8_000, "record.read", 4);
    const lateRead = event(now, "record.read", 3);
    const earlySpread = event(now - 8_000, "record.spread", 1);
    const centerSpread = event(now, "record.spread", 2);
    const laterSpread = event(now + 8_000, "record.spread", 5);
    await insertEvent(laterRead, env.DB);
    await insertEvent(laterSpread, env.DB);
    await insertEvent(earlySpread, env.DB);
    await insertEvent(lateRead, env.DB);
    await insertEvent(centerSpread, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlerts(testEnv, lateRead, now);
    await evaluateAlerts(testEnv, centerSpread, now);
    await evaluateAlerts(testEnv, lateRead, now);

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("reports the full count for a sampled alert window", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-full-count";
    const alertId = crypto.randomUUID();
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(7)),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;
    await createTenant(
      tenantId,
      "alert-full-count",
      "Alert full count",
      "owner",
      "alert-full-count-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Alert full count", "hosted", 400, now, env.DB);
    await createAlert(
      {
        alertId,
        tenantId,
        logId,
        action: "record.read",
        perActor: false,
        threshold: 3,
        windowSeconds: 10,
        webhookUrl: "https://hooks.example.com/audit",
        encryptedSecret: await encryptAlertSecret(
          testEnv,
          tenantId,
          alertId,
          new Uint8Array(32).fill(13)
        ),
        createdAt: now
      },
      env.DB
    );
    const events: AuditEventRow[] = Array.from({ length: 10 }, (_, index) => ({
      tenantId,
      logId,
      eventId: `alert-full-count-${index}`,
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
      status: "integrated",
      logIndex: index,
      createdAt: now,
      expiresAt: now + 400 * 86_400_000
    }));
    await insertEvents(events, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlerts(testEnv, events[0]!, now);

    const request = fetchMock.mock.calls[0]?.[1] as RequestInit | undefined;
    expect(JSON.parse(String(request?.body)).count).toBe(10);
  });

  it("reports the full count across distinct timestamps inside the alert window", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-alert-distinct-count";
    const alertId = crypto.randomUUID();
    const testEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(7)),
      WEBHOOK_SIGNING_SALT: "test-webhook-salt"
    }) as Env;
    await createTenant(
      tenantId,
      "alert-distinct-count",
      "Alert distinct count",
      "owner",
      "alert-distinct-count-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Alert distinct count", "hosted", 400, now, env.DB);
    await createAlert(
      {
        alertId,
        tenantId,
        logId,
        action: "record.read",
        perActor: false,
        threshold: 3,
        windowSeconds: 10,
        webhookUrl: "https://hooks.example.com/audit",
        encryptedSecret: await encryptAlertSecret(
          testEnv,
          tenantId,
          alertId,
          new Uint8Array(32).fill(13)
        ),
        createdAt: now
      },
      env.DB
    );
    const events: AuditEventRow[] = Array.from({ length: 10 }, (_, index) => ({
      tenantId,
      logId,
      eventId: `alert-distinct-count-${index}`,
      mode: "hosted",
      commitment: index.toString(16).padStart(64, "0"),
      eventTs: now + index * 1_000,
      actor: "service",
      action: "record.read",
      resource: `/records/${index}`,
      source: "test",
      seq: index,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex: index,
      createdAt: now + index * 1_000,
      expiresAt: now + 400 * 86_400_000
    }));
    await insertEvents(events, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlerts(testEnv, events[0]!, now);

    const request = fetchMock.mock.calls[0]?.[1] as RequestInit | undefined;
    expect(JSON.parse(String(request?.body)).count).toBe(10);
  });

  it("deduplicates the same event window across ingest-time boundaries", async () => {
    const { tenantId, logId, testEnv } = await createDedupeFixture("alert-event-boundary");
    const alertId = "alert-event-boundary-rule";
    await createDedupeAlert(tenantId, logId, testEnv, {
      alertId,
      action: "record.read",
      perActor: false,
      threshold: 2,
      windowSeconds: 60
    });
    const events = [
      dedupeEvent(tenantId, logId, "boundary-event-1", now, "record.read", "service", 0),
      dedupeEvent(tenantId, logId, "boundary-event-2", now + 1_000, "record.read", "service", 1)
    ];
    await insertEvents(events, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const ingestBoundary = (Math.floor(now / 60_000) + 1) * 60_000;

    await evaluateAlertJob(
      testEnv,
      tenantId,
      logId,
      [alertId],
      events.map((event) => event.eventId),
      ingestBoundary - 1
    );
    await evaluateAlertJob(
      testEnv,
      tenantId,
      logId,
      [alertId],
      events.map((event) => event.eventId),
      ingestBoundary + 1
    );

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("fires for distinct non-overlapping event-time windows in one ingest window", async () => {
    const { tenantId, logId, testEnv } = await createDedupeFixture("alert-distinct-event-windows");
    const alertId = "alert-distinct-event-windows-rule";
    await createDedupeAlert(tenantId, logId, testEnv, {
      alertId,
      action: "record.write",
      perActor: false,
      threshold: 2,
      windowSeconds: 10
    });
    const events = [
      dedupeEvent(
        tenantId,
        logId,
        "burst-one-event-1",
        now + 100_000,
        "record.write",
        "service",
        0
      ),
      dedupeEvent(
        tenantId,
        logId,
        "burst-one-event-2",
        now + 101_000,
        "record.write",
        "service",
        1
      ),
      dedupeEvent(
        tenantId,
        logId,
        "burst-two-event-1",
        now + 120_000,
        "record.write",
        "service",
        2
      ),
      dedupeEvent(tenantId, logId, "burst-two-event-2", now + 121_000, "record.write", "service", 3)
    ];
    await insertEvents(events, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [events[1]!.eventId], now);
    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [events[3]!.eventId], now);

    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("deduplicates per-actor alerts independently for each actor", async () => {
    const { tenantId, logId, testEnv } = await createDedupeFixture("alert-per-actor-dedupe");
    const alertId = "alert-per-actor-dedupe-rule";
    await createDedupeAlert(tenantId, logId, testEnv, {
      alertId,
      action: "record.read",
      perActor: true,
      threshold: 1,
      windowSeconds: 60
    });
    const events = [
      dedupeEvent(tenantId, logId, "actor-event-a", now, "record.read", "actor-a", 0),
      dedupeEvent(tenantId, logId, "actor-event-b", now, "record.read", "actor-b", 1)
    ];
    await insertEvents(events, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [events[0]!.eventId], now);
    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [events[1]!.eventId], now);

    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("stores a stable tenant-scoped keyed actor identifier", async () => {
    const first = await createDedupeFixture("alert-actor-key-tenant-a");
    const second = await createDedupeFixture("alert-actor-key-tenant-b");
    const firstAlertId = "alert-actor-key-tenant-a-rule";
    const secondAlertId = "alert-actor-key-tenant-b-rule";
    const actor = "private-actor-name";
    await createDedupeAlert(first.tenantId, first.logId, first.testEnv, {
      alertId: firstAlertId,
      action: "record.read",
      perActor: true,
      threshold: 1,
      windowSeconds: 60
    });
    await createDedupeAlert(second.tenantId, second.logId, second.testEnv, {
      alertId: secondAlertId,
      action: "record.read",
      perActor: true,
      threshold: 1,
      windowSeconds: 60
    });
    const firstEvents = [
      dedupeEvent(first.tenantId, first.logId, "actor-key-event-1", now, "record.read", actor, 0),
      dedupeEvent(
        first.tenantId,
        first.logId,
        "actor-key-event-2",
        now + 120_000,
        "record.read",
        actor,
        1
      )
    ];
    const secondEvent = dedupeEvent(
      second.tenantId,
      second.logId,
      "actor-key-event-3",
      now,
      "record.read",
      actor,
      0
    );
    await insertEvents([...firstEvents, secondEvent], env.DB);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async (_input: RequestInfo | URL, _init?: RequestInit) =>
          new Response(null, { status: 204 })
      )
    );

    await evaluateAlertJob(
      first.testEnv,
      first.tenantId,
      first.logId,
      [firstAlertId],
      [firstEvents[0]!.eventId],
      now
    );
    await evaluateAlertJob(
      first.testEnv,
      first.tenantId,
      first.logId,
      [firstAlertId],
      [firstEvents[1]!.eventId],
      now + 120_000
    );
    await evaluateAlertJob(
      second.testEnv,
      second.tenantId,
      second.logId,
      [secondAlertId],
      [secondEvent.eventId],
      now
    );

    const firstRows = await env.DB.prepare(
      "SELECT actor_key FROM alert_fires WHERE alert_id = ? ORDER BY window_from"
    )
      .bind(firstAlertId)
      .all<{ actor_key: string }>();
    const secondRows = await env.DB.prepare("SELECT actor_key FROM alert_fires WHERE alert_id = ?")
      .bind(secondAlertId)
      .all<{ actor_key: string }>();
    const firstKeys = firstRows.results?.map((row) => row.actor_key) ?? [];
    const secondKey = secondRows.results?.[0]?.actor_key;
    expect(firstKeys).toHaveLength(2);
    expect(firstKeys[0]).toMatch(/^[0-9a-f]{64}$/u);
    expect(firstKeys[0]).not.toContain(actor);
    expect(firstKeys[1]).toBe(firstKeys[0]);
    expect(secondKey).not.toBe(firstKeys[0]);
  });

  it("fires a qualifying window that does not overlap the largest prior-fired window", async () => {
    const { tenantId, logId, testEnv } = await createDedupeFixture("alert-overlap-window-choice");
    const alertId = "alert-overlap-window-choice-rule";
    await createDedupeAlert(tenantId, logId, testEnv, {
      alertId,
      action: "record.read",
      perActor: false,
      threshold: 3,
      windowSeconds: 60
    });
    const firstBurst = [
      dedupeEvent(tenantId, logId, "overlap-a-1", now + 30_000, "record.read", "service", 0),
      dedupeEvent(tenantId, logId, "overlap-a-2", now + 50_000, "record.read", "service", 1),
      dedupeEvent(tenantId, logId, "overlap-a-3", now + 90_000, "record.read", "service", 2)
    ];
    await insertEvents(firstBurst, env.DB);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);
    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [firstBurst[1]!.eventId], now);

    const supportingEvents = [
      dedupeEvent(tenantId, logId, "overlap-b-1", now - 40_000, "record.read", "service", 3),
      dedupeEvent(tenantId, logId, "overlap-b-2", now - 20_000, "record.read", "service", 4),
      dedupeEvent(tenantId, logId, "overlap-b-3", now + 20_000, "record.read", "service", 5),
      dedupeEvent(tenantId, logId, "overlap-b-4", now + 40_000, "record.read", "service", 6)
    ];
    const lateEvent = dedupeEvent(
      tenantId,
      logId,
      "overlap-b-late",
      now,
      "record.read",
      "service",
      7
    );
    await insertEvents([...supportingEvents, lateEvent], env.DB);
    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [lateEvent.eventId], now);

    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("keeps backfilled event fire claims through retention from ingestion", async () => {
    const { tenantId, logId, testEnv } = await createDedupeFixture("alert-backfill-retention");
    const alertId = "alert-backfill-retention-rule";
    await createDedupeAlert(tenantId, logId, testEnv, {
      alertId,
      action: "record.read",
      perActor: false,
      threshold: 1,
      windowSeconds: 60
    });
    const eventTs = now - 401 * 86_400_000;
    const firstEvent = {
      ...dedupeEvent(tenantId, logId, "backfill-event-1", eventTs, "record.read", "service", 0),
      createdAt: now,
      expiresAt: now + 400 * 86_400_000
    };
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await insertEvents([firstEvent], env.DB);
    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [firstEvent.eventId], now);
    await pruneAlertFires(now, env.DB);

    const savedFire = await env.DB.prepare("SELECT fired_at FROM alert_fires WHERE alert_id = ?")
      .bind(alertId)
      .first<{ fired_at: number }>();
    expect(savedFire?.fired_at).toBe(Math.floor(now / 1000));

    const laterEvent = {
      ...dedupeEvent(
        tenantId,
        logId,
        "backfill-event-2",
        eventTs + 1_000,
        "record.read",
        "service",
        1
      ),
      createdAt: now + 1_000,
      expiresAt: now + 400 * 86_400_000
    };
    await insertEvents([laterEvent], env.DB);
    await evaluateAlertJob(testEnv, tenantId, logId, [alertId], [laterEvent.eventId], now + 1_000);

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
