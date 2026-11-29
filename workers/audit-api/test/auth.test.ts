import { env } from "cloudflare:test";
import { clearJwksCacheForTest } from "@driped/worker-kit";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createApiKey as generateApiKey, parseApiKey } from "../src/crypto.js";
import {
  createApiKey as createKeyRecord,
  createLog,
  createTenant,
  findApiKey,
  setMember
} from "../src/data.js";
import { app } from "../src/index.js";
import type { Env } from "../src/types.js";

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
    INGEST: { send: vi.fn(async () => undefined) },
    ALLOWED_ORIGINS: "https://console.test"
  }) as Env;
}

async function consoleRequest(
  userId: string,
  path: string,
  init: RequestInit = {}
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("authorization", `Bearer ${await tokenFor(userId)}`);
  if (init.body !== undefined) headers.set("content-type", "application/json");
  return app.fetch(new Request(`https://audit.test${path}`, { ...init, headers }), requestEnv());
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
  await createKeyRecord(
    {
      keyId: crypto.randomUUID(),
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
  return { tenantId, key: generated.key };
}

describe("Audit API key tenancy and scopes", () => {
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
