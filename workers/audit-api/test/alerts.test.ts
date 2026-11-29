import { env } from "cloudflare:test";
import { encodeBase64, encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { evaluateAlerts } from "../src/alerts.js";
import { encryptAlertSecret } from "../src/crypto.js";
import { createAlert, createLog, createTenant, insertEvent } from "../src/data.js";
import type { AlertRow, AuditEventRow, Env } from "../src/types.js";

const now = 1_700_000_000_000;
const encoder = new TextEncoder();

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
      lastFiredWindow: null,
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
      lastFiredWindow: null,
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
});
