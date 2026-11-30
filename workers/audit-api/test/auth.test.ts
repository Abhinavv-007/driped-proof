import { env as workerEnv } from "cloudflare:test";
import { clearJwksCacheForTest } from "@driped/worker-kit";
import {
  encodeBase64,
  formatCheckpoint,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { verifyAuditBundleBytes } from "../../../packages/verify-cli/src/audit-bundle.js";
import { createApiKey as generateApiKey, parseApiKey } from "../src/crypto.js";
import {
  createApiKey as createKeyRecord,
  createLog,
  createTenant,
  createExport,
  findApiKey,
  getExport,
  getLog,
  insertEvent,
  insertEvents,
  markExportExpired,
  markExportFailed,
  markExportReady,
  scheduleErasure,
  setMember
} from "../src/data.js";
import { app } from "../src/index.js";
import { runScheduledRpc } from "./scheduled-rpc.js";
import { payloadKey, storePendingConsoleAction } from "../src/events.js";
import { processAuditExport } from "../src/export.js";
import { auditEntry, processQueueMessages } from "../src/queue.js";
import { r2Budget } from "../src/r2-budget.js";
import type { Env, ProofCoreClient } from "../src/types.js";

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

const now = 1_700_000_000_000;
const encoder = new TextEncoder();
const jwksUrl = "https://jwks.audit.test/keys";
let privateKey: CryptoKey;
let publicJwk: JsonWebKey;

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

async function tokenFor(userId: string): Promise<string> {
  const header = base64Url(encoder.encode(JSON.stringify({ alg: "RS256", kid: "audit-test-key" })));
  const current = Math.floor(Date.now() / 1000);
  const payload = base64Url(
    encoder.encode(
      JSON.stringify({
        aud: "audit-test-project",
        iss: "https://securetoken.google.com/audit-test-project",
        sub: userId,
        iat: current,
        exp: current + 3600,
        auth_time: current
      })
    )
  );
  const input = `${header}.${payload}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, encoder.encode(input))
  );
  return `${input}.${base64Url(signature)}`;
}

function requestEnv(): Env {
  return Object.assign(Object.create(env), {
    FIREBASE_PROJECT_ID: "audit-test-project",
    ENVIRONMENT: "test",
    TEST_JWKS_URL: jwksUrl,
    AUDIT_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(4))),
    WEBHOOK_SIGNING_SALT: "audit-test-salt",
    INGEST: { sendBatch: vi.fn(async () => undefined) },
    AUDIT_EXPORT: { send: vi.fn(async () => undefined) },
    ALLOWED_ORIGINS: "https://console.test"
  }) as Env;
}

async function consoleRequest(
  userId: string,
  path: string,
  init: RequestInit = {},
  requestEnvironment: Env = requestEnv()
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("authorization", `Bearer ${await tokenFor(userId)}`);
  if (init.body !== undefined) headers.set("content-type", "application/json");
  return app.fetch(
    new Request(`https://audit.test${path}`, { ...init, headers }),
    requestEnvironment
  );
}

beforeAll(async () => {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256"
    },
    true,
    ["sign", "verify"]
  );
  privateKey = pair.privateKey;
  publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  publicJwk.kid = "audit-test-key";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
});

beforeEach(async () => {
  clearJwksCacheForTest();
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) =>
      String(input) === jwksUrl
        ? new Response(JSON.stringify({ keys: [publicJwk] }), {
            headers: { "cache-control": "max-age=0", "content-type": "application/json" }
          })
        : new Response(null, { status: 404 })
    )
  );
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits;"
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

async function fixture(scopes: string[]) {
  const tenantId = crypto.randomUUID();
  await createTenant(
    tenantId,
    "audit-tenant",
    "Audit tenant",
    "owner-user",
    "audit-tenant-console",
    now,
    env.DB
  );
  await createLog(tenantId, "audit-log-1234", "Events", "hosted", 400, now, env.DB);
  const generated = generateApiKey("live");
  const keyId = crypto.randomUUID();
  await createKeyRecord(
    {
      keyId,
      keyHash: generated.keyHash,
      tenantId,
      logId: "audit-log-1234",
      label: "test",
      scopes,
      now
    },
    env.DB
  );
  const parsed = parseApiKey(generated.key);
  expect(parsed?.hash).toBe(generated.keyHash);
  expect(await findApiKey(generated.keyHash, env.DB)).not.toBeNull();
  return { tenantId, key: generated.key, keyId };
}

describe("Audit API key tenancy and scopes", () => {
  it("does not create an API key when console audit writes are frozen", async () => {
    const { tenantId } = await fixture(["read"]);
    const frozenEnv = Object.assign(Object.create(requestEnv()), {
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
    const response = await consoleRequest(
      "owner-user",
      "/v1/console/logs/audit-log-1234/keys",
      {
        method: "POST",
        body: JSON.stringify({ label: "frozen-key", scopes: ["read"] })
      },
      frozenEnv
    );
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "storage_quota_reached" });
    const key = await env.DB.prepare(
      "SELECT key_id FROM api_keys WHERE tenant_id = ? AND log_id = ? AND label = ?"
    )
      .bind(tenantId, "audit-log-1234", "frozen-key")
      .first();
    expect(key).toBeNull();
  });

  it("revokes keys during a write freeze and integrates the pending audit event after thaw", async () => {
    const { key, keyId, tenantId } = await fixture(["read"]);
    const frozenEnv = Object.assign(Object.create(requestEnv()), {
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
    const response = await consoleRequest(
      "owner-user",
      `/v1/console/logs/audit-log-1234/keys/${keyId}`,
      { method: "DELETE" },
      frozenEnv
    );
    expect(response.status).toBe(204);

    const rejected = await app.request(
      "/v1/logs/audit-log-1234/events",
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(rejected.status).toBe(401);

    const pending = await env.DB.prepare(
      "SELECT event_id, mode, status, actor, action, resource, commitment, event_ts, created_at, deferred_payload FROM audit_events WHERE tenant_id = ? AND log_id = ? AND action = 'console.key.revoke'"
    )
      .bind(tenantId, "audit-tenant-console")
      .first<{
        event_id: string;
        mode: string;
        status: string;
        actor: string;
        action: string;
        resource: string;
        commitment: string;
        event_ts: number;
        created_at: number;
        deferred_payload: ArrayBuffer | null;
      }>();
    expect(pending).toMatchObject({
      mode: "hosted",
      status: "pending",
      actor: "owner-user",
      action: "console.key.revoke",
      resource: `key/${keyId}`
    });
    expect(pending?.deferred_payload).not.toBeNull();
    if (pending === null) throw new Error("Missing pending key-revocation audit event");
    expect(
      await env.EVENTS.get(payloadKey(tenantId, "audit-tenant-console", pending.event_id))
    ).toBeNull();

    const sendBatch = vi.fn(async () => undefined);
    const thawedEnv = Object.assign(Object.create(requestEnv()), {
      INGEST: { sendBatch }
    }) as Env;
    await runScheduledRpc(thawedEnv, now);
    expect(sendBatch).toHaveBeenCalledWith([
      { body: { tenantId, logId: "audit-tenant-console", eventId: pending.event_id } }
    ]);
    const origin = "proof.abhnv.in/audit/audit-tenant-console";
    const proofEntry = auditEntry(pending.commitment, pending.event_ts);
    const seed = new Uint8Array(32).fill(7);
    const proofRoot = rootFromLeaves([proofEntry]);
    const receipt = {
      v: 1 as const,
      origin,
      index: 0,
      entry: encodeBase64(proofEntry),
      checkpoint: signNote(
        formatCheckpoint({ origin, size: 1n, root: proofRoot, extensions: [] }),
        origin,
        seed
      ),
      proof: []
    };
    const keyForLog = verifierKeyForSeed(origin, seed);
    const proof: ProofCoreClient = {
      append: vi.fn(async () => [receipt]),
      r2Budget: safeR2Budget,
      receipt: async () => receipt,
      verifierKey: async () => keyForLog,
      consistency: async () => ({ checkpoint: receipt.checkpoint, proof: [] }),
      signReadUrl: async () => ""
    };
    const ingestEnv = Object.assign(Object.create(thawedEnv), { PROOF: proof }) as Env;
    await processQueueMessages(
      ingestEnv,
      [{ tenantId, logId: "audit-tenant-console", eventId: pending.event_id }],
      now
    );
    const integrated = await env.DB.prepare(
      "SELECT mode, status, deferred_payload FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ?"
    )
      .bind(tenantId, "audit-tenant-console", pending.event_id)
      .first<{ mode: string; status: string; deferred_payload: ArrayBuffer | null }>();
    expect(integrated).toEqual({
      mode: "hosted",
      status: "integrated",
      deferred_payload: null
    });
    expect(
      await env.EVENTS.get(payloadKey(tenantId, "audit-tenant-console", pending.event_id))
    ).not.toBeNull();

    const exportId = crypto.randomUUID();
    const cursor = JSON.stringify({
      phase: "events",
      lastIndex: -1,
      part: 0,
      count: 0,
      maxIndex: 0,
      createdBefore: pending.created_at,
      checkpoint: receipt.checkpoint,
      proof: [],
      verifierKey: keyForLog,
      size: 1,
      root: encodeBase64(proofRoot),
      manifestTo: pending.event_ts
    });
    await createExport(
      exportId,
      tenantId,
      "audit-tenant-console",
      undefined,
      undefined,
      cursor,
      pending.created_at,
      env.DB
    );
    const exportEnv = Object.assign(Object.create(ingestEnv), {
      AUDIT_EXPORT: { send: vi.fn(async () => undefined) }
    }) as Env;
    let exported = await getExport(tenantId, "audit-tenant-console", exportId, env.DB);
    for (let attempt = 0; attempt < 10 && exported?.state === "building"; attempt += 1) {
      await processAuditExport(exportEnv, { exportId });
      exported = await getExport(tenantId, "audit-tenant-console", exportId, env.DB);
    }
    expect(exported?.state).toBe("ready");
    if (exported === null || exported.objectKey === null) throw new Error("Missing export ZIP");
    const bundle = await env.EVENTS.get(exported.objectKey);
    if (bundle === null) throw new Error("Missing export ZIP object");
    expect(
      verifyAuditBundleBytes(new Uint8Array(await bundle.arrayBuffer()), keyForLog)
    ).toMatchObject({ eventCount: 1, checkpointSize: 1 });

    const searchResponse = await consoleRequest(
      "owner-user",
      "/v1/console/logs/audit-tenant-console/events",
      {},
      requestEnv()
    );
    expect(searchResponse.status).toBe(200);
    const search = (await searchResponse.json()) as {
      events: Array<{ id: string; event?: Record<string, unknown> }>;
    };
    expect(search.events).toContainEqual(
      expect.objectContaining({
        id: pending.event_id,
        event: expect.objectContaining({
          action: "console.key.revoke",
          resource: `key/${keyId}`
        })
      })
    );
  });

  it("rejects oversized deferred console action payloads", async () => {
    const { tenantId } = await fixture(["read"]);
    const log = await getLog(tenantId, "audit-tenant-console", env.DB);
    if (log === null) throw new Error("Missing console log");
    await expect(
      storePendingConsoleAction(
        requestEnv(),
        log,
        {
          actor: "owner-user",
          action: "console.key.revoke",
          resource: "x".repeat(17_000),
          ts: now
        },
        now
      )
    ).rejects.toMatchObject({ status: 413 });
    const row = await env.DB.prepare(
      "SELECT event_id FROM audit_events WHERE tenant_id = ? AND log_id = ? AND action = 'console.key.revoke'"
    )
      .bind(tenantId, "audit-tenant-console")
      .first();
    expect(row).toBeNull();
  });

  it("rejects event ingestion while Proof Core writes are frozen", async () => {
    const { key } = await fixture(["append"]);
    const frozenEnv = Object.assign(Object.create(env), {
      ENVIRONMENT: "test",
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
    const response = await app.request(
      "/v1/logs/audit-log-1234/events",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${key}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({ events: [] })
      },
      frozenEnv
    );
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "storage_quota_reached" });
    expect(response.headers.get("retry-after")).toBe("3600");
  });

  it("allows every routed HTTP method in CORS preflight", async () => {
    const response = await app.request(
      "/v1/logs/audit-log-1234/events",
      {
        method: "OPTIONS",
        headers: {
          origin: "https://console.test",
          "access-control-request-method": "PUT"
        }
      },
      requestEnv()
    );
    expect(response.headers.get("access-control-allow-methods")).toBe(
      "GET, POST, PUT, DELETE, OPTIONS"
    );
  });

  it("enforces scopes and returns 404 for a URL log mismatch", async () => {
    const { key } = await fixture(["append"]);
    const otherTenantId = crypto.randomUUID();
    await createTenant(
      otherTenantId,
      "other-audit-tenant",
      "Other tenant",
      "other-owner",
      "other-audit-tenant-console",
      now,
      env.DB
    );
    await createLog(otherTenantId, "other-audit-log-1234", "Other log", "hosted", 400, now, env.DB);
    const denied = await app.request(
      "/v1/logs/audit-log-1234/events",
      {
        headers: { authorization: `Bearer ${key}` }
      },
      env
    );
    expect(denied.status).toBe(403);
    const mismatched = await app.request(
      "/v1/logs/other-audit-log-1234/events",
      {
        headers: { authorization: `Bearer ${key}` }
      },
      env
    );
    expect(mismatched.status).toBe(404);
  });

  it("allows only the key's tenant and log to search", async () => {
    const { key } = await fixture(["read"]);
    const response = await app.request(
      "/v1/logs/audit-log-1234/events",
      {
        headers: { authorization: `Bearer ${key}` }
      },
      env
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ events: [], nextCursor: null });
  });

  it("pages source summaries and truncates excessive gaps", async () => {
    const { key, tenantId } = await fixture(["read"]);
    const events = [
      ...Array.from({ length: 102 }, (_, index) => ({
        tenantId,
        logId: "audit-log-1234",
        eventId: `source-event-${index}`,
        mode: "commit" as const,
        commitment: index.toString(16).padStart(64, "0"),
        eventTs: now + index * 1000,
        actor: null,
        action: index === 101 ? "audit.heartbeat" : "read",
        resource: null,
        source: "source-000",
        seq: index === 0 ? 1 : index * 2 + 1,
        subjectHash: null,
        dekGeneration: 0,
        status: "integrated" as const,
        logIndex: index,
        createdAt: now,
        expiresAt: now + 400 * 86_400_000
      })),
      ...Array.from({ length: 101 }, (_, index) => ({
        tenantId,
        logId: "audit-log-1234",
        eventId: `other-source-event-${index}`,
        mode: "commit" as const,
        commitment: (index + 102).toString(16).padStart(64, "0"),
        eventTs: now + (index + 102) * 1000,
        actor: null,
        action: "read",
        resource: null,
        source: `source-${String(index + 1).padStart(3, "0")}`,
        seq: 1,
        subjectHash: null,
        dekGeneration: 0,
        status: "integrated" as const,
        logIndex: index + 102,
        createdAt: now,
        expiresAt: now + 400 * 86_400_000
      }))
    ];
    for (let offset = 0; offset < events.length; offset += 100) {
      await insertEvents(events.slice(offset, offset + 100), env.DB);
    }

    const response = await app.request(
      "/v1/logs/audit-log-1234/sources",
      { headers: { authorization: `Bearer ${key}` } },
      env
    );
    expect(response.status).toBe(200);
    const firstPage = (await response.json()) as {
      sources: Array<{
        source: string;
        lastSeq: number | null;
        gaps: number[][];
        gapsTruncated: boolean;
        lastHeartbeat: number | null;
      }>;
      nextCursor: string | null;
    };
    expect(firstPage.sources).toHaveLength(100);
    expect(firstPage.sources[0]).toMatchObject({
      source: "source-000",
      lastSeq: 203,
      gaps: Array.from({ length: 100 }, (_, index) => [index * 2 + 2, index * 2 + 2]),
      gapsTruncated: true,
      lastHeartbeat: now + 101_000
    });
    expect(firstPage.nextCursor).toBe("source-099");

    const secondResponse = await app.request(
      `/v1/logs/audit-log-1234/sources?cursor=${firstPage.nextCursor}`,
      { headers: { authorization: `Bearer ${key}` } },
      env
    );
    const secondPage = (await secondResponse.json()) as {
      sources: Array<{ source: string }>;
      nextCursor: string | null;
    };
    expect(secondPage.sources.map((source) => source.source)).toEqual(["source-100", "source-101"]);
    expect(secondPage.nextCursor).toBeNull();
  });

  it("rejects append batches over 100 events", async () => {
    expect(env.TEST_R2_BUDGET).toBe("unfrozen");
    expect(env.ENVIRONMENT).toBe("test");
    await expect(r2Budget(env)).resolves.toMatchObject({ writesFrozen: false });
    const { key } = await fixture(["append"]);
    const events = Array.from({ length: 101 }, () => ({
      actor: "service",
      action: "read",
      resource: "/records/1",
      ts: now
    }));
    const response = await app.request(
      "/v1/logs/audit-log-1234/events",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${key}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({ events })
      },
      env
    );
    expect(response.status).toBe(400);
  });

  it("returns 202 while an export is building", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const exportId = crypto.randomUUID();
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      JSON.stringify({ phase: "events", lastIndex: -1, part: 0 }),
      now,
      env.DB
    );
    const response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(202);
    expect(await response.json()).toEqual({ state: "building" });
  });

  it("returns 410 for an export that failed in the queue", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const exportId = crypto.randomUUID();
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      now,
      env.DB
    );
    await markExportFailed(exportId, env.DB);
    const response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(410);
    expect(await response.json()).toEqual({ state: "failed" });
  });

  it("blocks ready exports while an erasure is due", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const exportId = crypto.randomUUID();
    const objectKey = `exports/${tenantId}/audit-log-1234/${exportId}.zip`;
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      now - 1,
      env.DB
    );
    await markExportReady(exportId, objectKey, env.DB);
    await env.EVENTS.put(objectKey, new Uint8Array([1, 2, 3]));
    await scheduleErasure(
      tenantId,
      "audit-log-1234",
      "b".repeat(64),
      now,
      0,
      "export erasure test",
      env.DB
    );

    const pendingEnv = Object.assign(Object.create(requestEnv()), { TEST_NOW: String(now) }) as Env;
    const pendingResponse = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      pendingEnv
    );
    expect(pendingResponse.status).toBe(409);
    expect(await pendingResponse.json()).toEqual({ error: "erasure_pending" });

    await runScheduledRpc(requestEnv(), now);

    const readyExportId = crypto.randomUUID();
    const readyObjectKey = `exports/${tenantId}/audit-log-1234/${readyExportId}.zip`;
    await createExport(
      readyExportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      now + 1,
      env.DB
    );
    await markExportReady(readyExportId, readyObjectKey, env.DB);
    await env.EVENTS.put(readyObjectKey, new Uint8Array([4, 5, 6]));
    const readyEnv = Object.assign(Object.create(requestEnv()), {
      TEST_NOW: String(now + 1)
    }) as Env;
    const readyResponse = await app.request(
      `/v1/logs/audit-log-1234/exports/${readyExportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      readyEnv
    );
    expect(readyResponse.status).toBe(200);
    expect(new Uint8Array(await readyResponse.arrayBuffer())).toEqual(new Uint8Array([4, 5, 6]));
  });

  it("returns size guidance for an oversized export", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const exportId = crypto.randomUUID();
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      now,
      env.DB
    );
    await markExportFailed(exportId, env.DB, "export_too_large");

    const response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(410);
    expect(await response.json()).toEqual({
      state: "failed",
      error: "export_too_large",
      message: "Narrow the requested time range or split it into smaller exports."
    });
  });

  it("expires stored exports when a subject erasure destroys the log DEK", async () => {
    const { key, tenantId } = await fixture(["export", "admin"]);
    const exportId = crypto.randomUUID();
    const objectKey = `exports/${tenantId}/audit-log-1234/${exportId}.zip`;
    const partKey = `exports/${tenantId}/audit-log-1234/${exportId}/part-0.jsonl`;
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      now - 1,
      env.DB
    );
    await markExportReady(exportId, objectKey, env.DB);
    await env.EVENTS.put(objectKey, new Uint8Array([1, 2, 3]));
    await env.EVENTS.put(partKey, new Uint8Array([4, 5, 6]));
    await scheduleErasure(tenantId, "audit-log-1234", "a".repeat(64), now, 0, "erase", env.DB);

    await runScheduledRpc(requestEnv(), now);

    const response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(410);
    expect(await response.json()).toEqual({ state: "expired" });
    expect(await env.EVENTS.get(objectKey)).toBeNull();
    expect(await env.EVENTS.get(partKey)).toBeNull();
  });

  it("expires old exports even when Class A usage prevents object cleanup", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const exportId = crypto.randomUUID();
    const objectKey = `exports/${tenantId}/audit-log-1234/${exportId}.zip`;
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      now - 8 * 86_400_000,
      env.DB
    );
    await markExportReady(exportId, objectKey, env.DB);
    await env.EVENTS.put(objectKey, new Uint8Array([1, 2, 3]));
    const frozenEnv = Object.assign(Object.create(requestEnv()), {
      TEST_R2_BUDGET: "strict",
      PROOF: {
        r2Budget: async () => ({
          writesFrozen: true,
          readsFrozen: false,
          reasons: ["class_a_limit"],
          storageBytes: 0,
          classA: 990_000,
          classB: 0,
          checkedAt: Date.now()
        })
      }
    }) as Env;

    await runScheduledRpc(frozenEnv, now);

    const response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(410);
    expect(await response.json()).toEqual({ state: "expired" });
    expect(await env.EVENTS.get(objectKey)).not.toBeNull();
  });

  it("cleans expired exports after unfreezing and retains the row until day seven", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const exportId = crypto.randomUUID();
    const createdAt = now - 86_400_000;
    const objectKey = `exports/${tenantId}/audit-log-1234/${exportId}.zip`;
    const partKey = `exports/${tenantId}/audit-log-1234/${exportId}/part-0`;
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      undefined,
      undefined,
      null,
      createdAt,
      env.DB
    );
    await markExportReady(exportId, objectKey, env.DB);
    await markExportExpired(exportId, env.DB);
    await env.EVENTS.put(objectKey, new Uint8Array([1, 2, 3]));
    await env.EVENTS.put(partKey, new Uint8Array([4, 5, 6]));
    const frozenEnv = Object.assign(Object.create(requestEnv()), {
      TEST_R2_BUDGET: "strict",
      PROOF: {
        r2Budget: async () => ({
          writesFrozen: true,
          readsFrozen: false,
          reasons: ["class_a_limit"],
          storageBytes: 0,
          classA: 990_000,
          classB: 0,
          checkedAt: Date.now()
        })
      }
    }) as Env;

    await runScheduledRpc(frozenEnv, now);
    expect(await env.EVENTS.get(objectKey)).not.toBeNull();
    expect(await getExport(tenantId, "audit-log-1234", exportId, env.DB)).toMatchObject({
      state: "expired",
      cursor: "cleanup"
    });
    let response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(410);

    const unfrozenEnv = requestEnv();
    await runScheduledRpc(unfrozenEnv, now);
    expect(await env.EVENTS.get(objectKey)).toBeNull();
    expect(await env.EVENTS.get(partKey)).toBeNull();
    expect(await getExport(tenantId, "audit-log-1234", exportId, env.DB)).toMatchObject({
      state: "expired",
      cursor: null
    });
    response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(410);

    await runScheduledRpc(unfrozenEnv, createdAt + 7 * 86_400_000 + 1);
    expect(await getExport(tenantId, "audit-log-1234", exportId, env.DB)).toBeNull();
    response = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(response.status).toBe(404);
  });

  it("expires ready hosted exports whose second-rounded range includes a retention-expired event", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const eventId = crypto.randomUUID();
    const eventTs = now - 10;
    const exportId = crypto.randomUUID();
    const unrelatedExportId = crypto.randomUUID();
    const objectKey = `exports/${tenantId}/audit-log-1234/${exportId}.zip`;
    const unrelatedObjectKey = `exports/${tenantId}/audit-log-1234/${unrelatedExportId}.zip`;
    await insertEvent(
      {
        tenantId,
        logId: "audit-log-1234",
        eventId,
        mode: "hosted",
        commitment: "a".repeat(64),
        eventTs,
        actor: "service",
        action: "record.read",
        resource: "/records/1",
        source: null,
        seq: null,
        subjectHash: null,
        dekGeneration: 0,
        status: "integrated",
        logIndex: 0,
        createdAt: eventTs,
        expiresAt: now
      },
      env.DB
    );
    await env.EVENTS.put(payloadKey(tenantId, "audit-log-1234", eventId), new Uint8Array([1]));
    await createExport(
      exportId,
      tenantId,
      "audit-log-1234",
      eventTs + 1,
      eventTs + 100,
      null,
      now - 1,
      env.DB
    );
    await createExport(
      unrelatedExportId,
      tenantId,
      "audit-log-1234",
      eventTs + 1_000,
      eventTs + 2_000,
      null,
      now - 1,
      env.DB
    );
    await markExportReady(exportId, objectKey, env.DB);
    await markExportReady(unrelatedExportId, unrelatedObjectKey, env.DB);
    await env.EVENTS.put(objectKey, new Uint8Array([2]));
    await env.EVENTS.put(unrelatedObjectKey, new Uint8Array([3]));

    await runScheduledRpc(requestEnv(), now);

    const expired = await app.request(
      `/v1/logs/audit-log-1234/exports/${exportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(expired.status).toBe(410);
    expect(await expired.json()).toEqual({ state: "expired" });
    await runScheduledRpc(requestEnv(), now + 5 * 60_000);
    expect(await env.EVENTS.get(objectKey)).toBeNull();

    const unrelated = await app.request(
      `/v1/logs/audit-log-1234/exports/${unrelatedExportId}`,
      { headers: { authorization: `Bearer ${key}` } },
      requestEnv()
    );
    expect(unrelated.status).toBe(200);
    expect(await env.EVENTS.get(unrelatedObjectKey)).not.toBeNull();
  });

  it("creates a bounded background export and enqueues its worker job", async () => {
    const { key, tenantId } = await fixture(["export"]);
    const origin = "proof.abhnv.in/audit/audit-log-1234";
    const seed = new Uint8Array(32).fill(11);
    const verifierKey = verifierKeyForSeed(origin, seed);
    const send = vi.fn(async () => undefined);
    const proof = {
      r2Budget: safeR2Budget,
      consistency: async () => ({
        checkpoint: signNote(
          formatCheckpoint({
            origin,
            size: 0n,
            root: rootFromLeaves([]),
            extensions: []
          }),
          origin,
          seed
        ),
        proof: []
      }),
      verifierKey: async () => verifierKey
    } as unknown as ProofCoreClient;
    const testEnv = Object.assign(Object.create(requestEnv()), {
      PROOF: proof,
      AUDIT_EXPORT: { send }
    }) as Env;
    const response = await app.request(
      "/v1/logs/audit-log-1234/exports",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${key}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({ from: 0, to: 1 })
      },
      testEnv
    );
    expect(response.status).toBe(202);
    const result = (await response.json()) as { exportId: string };
    expect(result.exportId).toBeTruthy();
    expect(send).toHaveBeenCalledWith({ exportId: result.exportId });
    expect(tenantId).toBeTruthy();
  });

  it("rejects exports whose checkpoint exceeds two million entries", async () => {
    const { key } = await fixture(["export"]);
    const origin = "proof.abhnv.in/audit/audit-log-1234";
    const send = vi.fn(async () => undefined);
    const proof = {
      r2Budget: safeR2Budget,
      consistency: async () => ({
        checkpoint: formatCheckpoint({
          origin,
          size: 2_000_001n,
          root: rootFromLeaves([]),
          extensions: []
        }),
        proof: []
      })
    } as unknown as ProofCoreClient;
    const testEnv = Object.assign(Object.create(requestEnv()), {
      PROOF: proof,
      AUDIT_EXPORT: { send }
    }) as Env;
    const response = await app.request(
      "/v1/logs/audit-log-1234/exports",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${key}`,
          "content-type": "application/json"
        },
        body: "{}"
      },
      testEnv
    );
    expect(response.status).toBe(413);
    expect(send).not.toHaveBeenCalled();
  });

  it("returns 404 for a console user outside the log's tenant", async () => {
    const tenantA = crypto.randomUUID();
    const tenantB = crypto.randomUUID();
    await createTenant(tenantA, "tenant-a", "A", "user-a", "tenant-a-console", now, env.DB);
    await createLog(tenantA, "audit-tenant-a-1234", "A", "hosted", 400, now, env.DB);
    await createTenant(tenantB, "tenant-b", "B", "user-b", "tenant-b-console", now, env.DB);
    await createLog(tenantB, "audit-tenant-b-1234", "B", "hosted", 400, now, env.DB);

    const response = await consoleRequest("user-a", "/v1/console/logs/audit-tenant-b-1234/stats");
    expect(response.status).toBe(404);
  });

  it("restricts console-log keys while keeping internal console appends", async () => {
    const { tenantId } = await fixture(["read"]);
    const allowed = await consoleRequest(
      "owner-user",
      "/v1/console/logs/audit-tenant-console/keys",
      {
        method: "POST",
        body: JSON.stringify({ label: "observer", scopes: ["read", "export"] })
      }
    );
    expect(allowed.status).toBe(201);

    for (const scope of ["append", "admin"]) {
      const response = await consoleRequest(
        "owner-user",
        "/v1/console/logs/audit-tenant-console/keys",
        {
          method: "POST",
          body: JSON.stringify({ label: "invalid", scopes: [scope] })
        }
      );
      expect(response.status).toBe(400);
    }

    const forged = generateApiKey("live");
    await createKeyRecord(
      {
        keyId: crypto.randomUUID(),
        keyHash: forged.keyHash,
        tenantId,
        logId: "audit-tenant-console",
        label: "forged",
        scopes: ["append"],
        now
      },
      env.DB
    );
    const response = await app.request(
      "/v1/logs/audit-tenant-console/events",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${forged.key}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          events: [{ actor: "attacker", action: "read", resource: "/records", ts: now }]
        })
      },
      requestEnv()
    );
    expect(response.status).toBe(403);
  });

  it("prevents auditors from mutating log keys", async () => {
    const tenantId = crypto.randomUUID();
    await createTenant(
      tenantId,
      "auditor-tenant",
      "Auditor",
      "owner",
      "auditor-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, "audit-auditor-1234", "Auditor log", "hosted", 400, now, env.DB);
    await setMember(tenantId, "read-only-auditor", "auditor", now, env.DB);

    const response = await consoleRequest(
      "read-only-auditor",
      "/v1/console/logs/audit-auditor-1234/keys",
      {
        method: "POST",
        body: JSON.stringify({ label: "should not exist", scopes: ["read"] })
      }
    );
    expect(response.status).toBe(403);
  });
});
