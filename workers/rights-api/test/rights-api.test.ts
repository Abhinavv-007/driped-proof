import { env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { clearJwksCacheForTest } from "@driped/worker-kit";
import * as authModule from "@driped/worker-kit";
import * as dataModule from "../src/data.js";
import { commitDeadlineEvent, getRequest, reserveEvent, updateState } from "../src/data.js";
import app from "../src/index.js";
import type { Env, WorkflowParams } from "../src/types.js";
import {
  applyEvent,
  buildBoardPack,
  messageCommitment,
  newRequestToken,
  verifyBoardPack
} from "@driped/rights";
import {
  encodeBase64,
  formatCheckpoint,
  leafHash,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";

const encoder = new TextEncoder();
let privateKey: CryptoKey;
let publicJwk: JsonWebKey;

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

async function tokenFor(userId: string): Promise<string> {
  const header = base64Url(encoder.encode(JSON.stringify({ alg: "RS256", kid: "test-key" })));
  const now = Math.floor(Date.now() / 1000);
  const payload = base64Url(
    encoder.encode(
      JSON.stringify({
        aud: "rights-test-project",
        iss: "https://securetoken.google.com/rights-test-project",
        sub: userId,
        iat: now,
        exp: now + 3600,
        auth_time: now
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
  const base = env as unknown as Env;
  return {
    ...base,
    FIREBASE_PROJECT_ID: "rights-test-project",
    ENVIRONMENT: "test",
    TEST_JWKS_URL: "https://jwks.test/keys",
    ALLOWED_ORIGINS: "https://driped.in",
    ADMIN_SECRET: "test-admin-secret",
    PROOF: {
      append: async (_origin, entries) =>
        entries.map((_entry, index) => ({ index, leafHash: "00", checkpoint: {} }) as never),
      receipt: async (_origin, index) => ({ index }) as never,
      verifierKey: async () => "vkey-test"
    },
    DEADLINES: {
      get: async () => {
        throw new Error("not found");
      },
      create: async () => ({ id: "workflow-test" })
    } as unknown as Workflow<WorkflowParams>
  };
}

async function authorizedFetch(
  userId: string,
  path: string,
  init: RequestInit = {}
): Promise<Response> {
  const token = await tokenFor(userId);
  const headers = new Headers(init.headers);
  headers.set("authorization", `Bearer ${token}`);
  headers.set("cf-connecting-ip", `test-${userId}`);
  if (init.body !== undefined) headers.set("content-type", "application/json");
  return app.fetch(new Request(`https://rights.test${path}`, { ...init, headers }), requestEnv());
}

describe("rights API", () => {
  it("serves security.txt before authentication", async () => {
    const response = await app.fetch(
      new Request("https://rights.test/.well-known/security.txt"),
      requestEnv()
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(response.headers.get("strict-transport-security")).toBe(
      "max-age=63072000; includeSubDomains"
    );
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await response.text()).toContain(
      "Canonical: https://rights.test/.well-known/security.txt"
    );
  });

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
    publicJwk.kid = "test-key";
    publicJwk.alg = "RS256";
    publicJwk.use = "sig";
    const database = (env as unknown as Env).DB;
    await database.batch([
      database.prepare(
        "CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, company_id TEXT NOT NULL, type TEXT NOT NULL, token TEXT NOT NULL, status TEXT NOT NULL, state_json TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0)"
      ),
      database.prepare(
        "CREATE UNIQUE INDEX IF NOT EXISTS requests_user_token ON requests(user_id, token)"
      ),
      database.prepare(
        "CREATE UNIQUE INDEX IF NOT EXISTS requests_one_open_type ON requests(user_id, company_id, type) WHERE status <> 'closed'"
      ),
      database.prepare(
        "CREATE TABLE IF NOT EXISTS request_events (id TEXT PRIMARY KEY, request_id TEXT NOT NULL, user_id TEXT NOT NULL, event TEXT NOT NULL, at INTEGER NOT NULL, received_at INTEGER, c TEXT, log_index INTEGER, receipt_json TEXT, created_at INTEGER NOT NULL, UNIQUE(user_id, request_id, event, at), FOREIGN KEY (request_id) REFERENCES requests(id) ON DELETE CASCADE)"
      ),
      database.prepare(
        "CREATE TABLE IF NOT EXISTS directory (id TEXT PRIMARY KEY, company TEXT NOT NULL, domains_json TEXT NOT NULL, channel_type TEXT NOT NULL, channel_value TEXT NOT NULL, identifier_kind TEXT NOT NULL, identifier_hint TEXT NOT NULL, source_url TEXT NOT NULL, last_checked TEXT NOT NULL, status TEXT NOT NULL)"
      ),
      database.prepare(
        "CREATE TABLE IF NOT EXISTS directory_flags (user_id TEXT NOT NULL, entry_id TEXT NOT NULL, reason TEXT NOT NULL, note TEXT NOT NULL, last_flag_at INTEGER NOT NULL, PRIMARY KEY(user_id, entry_id))"
      ),
      database.prepare(
        "CREATE TABLE IF NOT EXISTS push_subscriptions (user_id TEXT NOT NULL, endpoint TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(user_id, endpoint))"
      )
    ]);
  });

  beforeEach(async () => {
    clearJwksCacheForTest();
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      if (String(input) !== "https://jwks.test/keys") throw new Error("unexpected fetch");
      return new Response(JSON.stringify({ keys: [publicJwk] }), {
        headers: { "cache-control": "public, max-age=1200", "content-type": "application/json" }
      });
    });
    await env.DB.batch([
      env.DB.prepare("DELETE FROM request_events"),
      env.DB.prepare("DELETE FROM requests"),
      env.DB.prepare("DELETE FROM directory_flags"),
      env.DB.prepare("DELETE FROM directory"),
      env.DB.prepare("DELETE FROM push_subscriptions")
    ]);
  });

  it("returns generic 401s and applies security headers", async () => {
    const response = await app.fetch(new Request("https://rights.test/v1/requests"), requestEnv());
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
  });

  it("rejects tampered Firebase signatures", async () => {
    const token = await tokenFor("tampered-user");
    const [header, claims, signature = ""] = token.split(".");
    const changed = signature[0] === "A" ? "B" : "A";
    const response = await app.fetch(
      new Request("https://rights.test/v1/requests", {
        headers: { authorization: `Bearer ${header}.${claims}.${changed}${signature.slice(1)}` }
      }),
      requestEnv()
    );
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });

  it("rate limits failed authentication before token verification", async () => {
    const verify = vi.spyOn(authModule, "verifyFirebaseToken");
    const token = await tokenFor("rate-limit-user");
    const [header, claims, signature = ""] = token.split(".");
    const changed = signature[0] === "A" ? "B" : "A";
    const headers = { "cf-connecting-ip": "203.0.113.191" };
    for (let index = 0; index < 30; index += 1) {
      const response = await app.fetch(
        new Request("https://rights.test/v1/requests", {
          headers: {
            ...headers,
            authorization: `Bearer ${header}.${claims}.${changed}${signature.slice(1)}`
          }
        }),
        requestEnv()
      );
      expect(response.status).toBe(401);
    }
    expect(verify).toHaveBeenCalledTimes(30);
    const overLimit = await app.fetch(
      new Request("https://rights.test/v1/requests", {
        headers: { ...headers, authorization: `Bearer ${token}` }
      }),
      requestEnv()
    );
    expect(overLimit.status).toBe(429);
    expect(verify).toHaveBeenCalledTimes(30);
    verify.mockRestore();
  }, 120_000);

  it("allows 200 valid reads from one IP without charging the public IP bucket", async () => {
    const token = await tokenFor("read-burst-user");
    const headers = {
      "cf-connecting-ip": "203.0.113.192",
      authorization: `Bearer ${token}`
    };
    for (let index = 0; index < 200; index += 1) {
      const response = await app.fetch(
        new Request("https://rights.test/v1/requests", { headers }),
        requestEnv()
      );
      expect(response.status).toBe(200);
    }
  }, 120_000);

  it("rejects disallowed origins and retains security headers", async () => {
    const response = await app.fetch(
      new Request("https://rights.test/v1/log/key", {
        headers: { origin: "https://attacker.example" }
      }),
      requestEnv()
    );
    expect(response.status).toBe(403);
    expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("allows every routed HTTP method in CORS preflight", async () => {
    const response = await app.fetch(
      new Request("https://rights.test/v1/requests", {
        method: "OPTIONS",
        headers: {
          origin: "https://driped.in",
          "access-control-request-method": "PUT"
        }
      }),
      requestEnv()
    );
    expect(response.headers.get("access-control-allow-methods")).toBe(
      "GET, POST, PUT, DELETE, OPTIONS"
    );
  });

  it("rejects event fields that do not match the selected event", async () => {
    const response = await authorizedFetch("event-shape-user", "/v1/requests/missing/events", {
      method: "POST",
      body: JSON.stringify({
        event: "sent",
        at: Math.floor(Date.now() / 1000),
        c: "ef".repeat(32),
        penaltyAcknowledged: true
      })
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("persists and returns receivedAt for a reply recorded after no_reply", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("received-at-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-received-at", type: "access", token })
    });
    const { request } = (await created.json()) as {
      request: { id: string; state: import("@driped/rights").RightsState };
    };
    const sent = await authorizedFetch("received-at-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({
        event: "sent",
        at: request.state.createdAt,
        c: "ab".repeat(32)
      })
    });
    const sentResult = (await sent.json()) as { state: import("@driped/rights").RightsState };
    const noReply = applyEvent(sentResult.state, {
      type: "no_reply",
      at: sentResult.state.replyBy!
    });
    await updateState(
      "received-at-user",
      request.id,
      noReply,
      noReply.lastEventAt,
      (env as unknown as Env).DB
    );
    const receivedAt = sentResult.state.replyBy! - 1;
    const at = noReply.lastEventAt + 1;
    const reply = await authorizedFetch("received-at-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({ event: "reply", at, receivedAt, c: "cd".repeat(32) })
    });
    expect(reply.status).toBe(201);
    expect(await reply.json()).toMatchObject({
      state: { status: "replied" },
      receivedAt
    });
    const detail = await authorizedFetch("received-at-user", `/v1/requests/${request.id}`);
    const detailBody = (await detail.json()) as {
      request: { events: Array<{ event: string; receivedAt?: number }> };
    };
    expect(detailBody.request.events.find((event) => event.event === "reply")?.receivedAt).toBe(
      receivedAt
    );
  });

  it("scopes request reads to the authenticated Firebase subject", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("owner-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-a", type: "access", token })
    });
    expect(created.status).toBe(201);
    const { request } = (await created.json()) as { request: { id: string } };
    const otherUser = await authorizedFetch("other-user", `/v1/requests/${request.id}`);
    expect(otherUser.status).toBe(404);
    const foreignEvent = await authorizedFetch("other-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({
        event: "sent",
        at: Math.floor(Date.now() / 1000),
        c: "ab".repeat(32)
      })
    });
    expect(foreignEvent.status).toBe(404);
    const foreignDelete = await authorizedFetch("other-user", `/v1/requests/${request.id}`, {
      method: "DELETE"
    });
    expect(foreignDelete.status).toBe(404);
    const owner = await authorizedFetch("owner-user", `/v1/requests/${request.id}`);
    expect(owner.status).toBe(200);
  });

  it("enforces one open request per company and type plus unique user tokens", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("duplicate-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-duplicate", type: "access", token })
    });
    expect(created.status).toBe(201);
    const second = await authorizedFetch("duplicate-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({
        companyId: "company-duplicate",
        type: "access",
        token: newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)))
      })
    });
    expect(second.status).toBe(409);
    expect(await second.json()).toEqual({ error: "request_already_open" });
    const reused = await authorizedFetch("duplicate-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "different-company", type: "access", token })
    });
    expect(reused.status).toBe(409);
    expect(await reused.json()).toEqual({ error: "token_taken" });
  });

  it("logs commitment-only sent events and returns the prior receipt on retry", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("event-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-b", type: "correction", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const at = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({
      event: "sent",
      at,
      c: "ab".repeat(32)
    });
    const first = await authorizedFetch("event-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body
    });
    expect(first.status).toBe(201);
    expect(((await first.json()) as { state: { status: string } }).state.status).toBe("sent");
    const retry = await authorizedFetch("event-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body
    });
    expect(retry.status).toBe(200);
    expect(((await retry.json()) as { duplicate: boolean }).duplicate).toBe(true);
  });

  it("reserves a close before Proof append so a racing reply cannot reopen it", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("event-race-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-event-race", type: "access", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const at = Math.floor(Date.now() / 1000);
    await authorizedFetch("event-race-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({ event: "sent", at, c: "ab".repeat(32) })
    });
    let release = () => {};
    let started = () => {};
    const entered = new Promise<void>((resolve) => (started = resolve));
    const gate = new Promise<void>((resolve) => (release = resolve));
    const bindings = requestEnv();
    bindings.PROOF.append = async (_origin, entries) => {
      started();
      await gate;
      return entries.map((_entry, index) => ({ index, leafHash: "00", checkpoint: {} }) as never);
    };
    const closeToken = await tokenFor("event-race-user");
    const closeRequest = app.fetch(
      new Request(`https://rights.test/v1/requests/${request.id}/events`, {
        method: "POST",
        headers: { authorization: `Bearer ${closeToken}`, "content-type": "application/json" },
        body: JSON.stringify({ event: "closed", at: at + 1, c: "cd".repeat(32) })
      }),
      bindings
    );
    await entered;
    const detail = await authorizedFetch("event-race-user", `/v1/requests/${request.id}`);
    expect(
      ((await detail.json()) as { request: { state: { status: string } } }).request.state.status
    ).toBe("sent");
    const listed = await authorizedFetch("event-race-user", "/v1/requests");
    expect(
      ((await listed.json()) as { requests: Array<{ state: { status: string } }> }).requests[0]
        ?.state.status
    ).toBe("sent");
    const duplicate = await authorizedFetch("event-race-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({
        companyId: "company-event-race",
        type: "access",
        token: newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)))
      })
    });
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toEqual({ error: "request_already_open" });
    const pending = await getRequest("event-race-user", request.id, (env as unknown as Env).DB);
    expect(pending?.state.status).toBe("sent");
    const deadlineTransition = await commitDeadlineEvent(
      "event-race-user",
      request.id,
      "no_reply",
      at + 2,
      "sent",
      pending!.version,
      { ...pending!.state, status: "no_reply" },
      at + 2,
      (env as unknown as Env).DB
    );
    expect(deadlineTransition).toBe(false);
    const reply = await authorizedFetch("event-race-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({ event: "reply", at: at + 1, c: "ef".repeat(32) })
    });
    expect(reply.status).toBe(409);
    expect(await reply.json()).toEqual({ error: "conflict" });
    release();
    expect((await closeRequest).status).toBe(201);
    const current = await getRequest("event-race-user", request.id, (env as unknown as Env).DB);
    expect(current?.state.status).toBe("closed");
    expect(current?.events.map(({ event }) => event)).toEqual(["sent", "closed"]);
  });

  it("takes over reservations older than two minutes using the stored state", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("stale-event-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-stale-event", type: "access", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const at = Math.floor(Date.now() / 1000);
    const sent = await authorizedFetch("stale-event-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({ event: "sent", at, c: "ab".repeat(32) })
    });
    expect(sent.status).toBe(201);

    const db = (env as unknown as Env).DB;
    const current = await getRequest("stale-event-user", request.id, db);
    const reservedAt = Math.floor(Date.now() / 1000);
    const reservedVersion = await reserveEvent(
      "stale-event-user",
      request.id,
      current!.version,
      current!.state.status,
      "reply",
      reservedAt,
      db
    );
    expect(reservedVersion).toBe(current!.version + 1);
    const reservation = await db
      .prepare("SELECT status, updated_at FROM requests WHERE id = ?")
      .bind(request.id)
      .first<{ status: string; updated_at: number }>();
    expect(reservation).toEqual({ status: "pending:reply", updated_at: reservedAt });
    await db
      .prepare("UPDATE requests SET updated_at = ? WHERE id = ?")
      .bind(reservedAt - 121, request.id)
      .run();

    const takeover = await authorizedFetch(
      "stale-event-user",
      `/v1/requests/${request.id}/events`,
      {
        method: "POST",
        body: JSON.stringify({ event: "closed", at: at + 1, c: "cd".repeat(32) })
      }
    );
    expect(takeover.status).toBe(201);
    expect(((await takeover.json()) as { state: { status: string } }).state.status).toBe("closed");
    const closed = await getRequest("stale-event-user", request.id, db);
    expect(closed?.state.status).toBe("closed");
    expect(closed?.events.map(({ event }) => event)).toEqual(["sent", "closed"]);
  });

  it("reverts an event reservation when commitEvent throws", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("commit-error-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-commit-error", type: "access", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const commit = vi
      .spyOn(dataModule, "commitEvent")
      .mockRejectedValueOnce(new Error("D1 unavailable"));
    const response = await authorizedFetch(
      "commit-error-user",
      `/v1/requests/${request.id}/events`,
      {
        method: "POST",
        body: JSON.stringify({
          event: "sent",
          at: Math.floor(Date.now() / 1000),
          c: "ab".repeat(32)
        })
      }
    );
    commit.mockRestore();
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: "internal_error" });
    const db = (env as unknown as Env).DB;
    const current = await getRequest("commit-error-user", request.id, db);
    expect(current?.state.status).toBe("draft");
    const row = await db
      .prepare("SELECT status FROM requests WHERE id = ?")
      .bind(request.id)
      .first<{ status: string }>();
    expect(row?.status).toBe("draft");
  });

  it("does not leave an event row when erasure races a pending Proof append", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("erase-race-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-erase-race", type: "access", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    let release = () => {};
    let started = () => {};
    const entered = new Promise<void>((resolve) => (started = resolve));
    const gate = new Promise<void>((resolve) => (release = resolve));
    const bindings = requestEnv();
    bindings.PROOF.append = async (_origin, entries) => {
      started();
      await gate;
      return entries.map((_entry, index) => ({ index, leafHash: "00", checkpoint: {} }) as never);
    };
    const requestToken = await tokenFor("erase-race-user");
    const eventRequest = app.fetch(
      new Request(`https://rights.test/v1/requests/${request.id}/events`, {
        method: "POST",
        headers: { authorization: `Bearer ${requestToken}`, "content-type": "application/json" },
        body: JSON.stringify({
          event: "sent",
          at: Math.floor(Date.now() / 1000),
          c: "ab".repeat(32)
        })
      }),
      bindings
    );
    await entered;
    expect((await authorizedFetch("erase-race-user", "/v1/me", { method: "DELETE" })).status).toBe(
      200
    );
    release();
    expect((await eventRequest).status).toBe(409);
    const remaining = await (env as unknown as Env).DB.prepare(
      "SELECT COUNT(*) AS count FROM request_events WHERE user_id = ?"
    )
      .bind("erase-race-user")
      .first<{ count: number }>();
    expect(remaining?.count).toBe(0);
  });

  it("builds a TypeScript-verifiable Board pack from an API receipt", async () => {
    const seed = new Uint8Array(32).fill(42);
    const verifierKey = verifierKeyForSeed("proof.driped.in/rights", seed);
    const raw = new TextEncoder().encode("From: principal@example.test\r\n\r\nAccess request.\r\n");
    const salt = new Uint8Array(32).fill(17);
    const at = 1_800_000_000;
    const commitment = messageCommitment(raw, salt);
    const bindings = requestEnv();
    bindings.PROOF = {
      append: async (origin, entries) =>
        entries.map((entry, index) => ({
          v: 1,
          origin,
          index,
          entry: encodeBase64(entry),
          checkpoint: signNote(
            formatCheckpoint({
              origin,
              size: BigInt(index + 1),
              root: leafHash(entry),
              extensions: []
            }),
            origin,
            seed
          ),
          proof: []
        })) as never,
      receipt: async (_origin, index) => ({ index }) as never,
      verifierKey: async () => verifierKey
    };
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const createToken = await tokenFor("board-pack-user");
    const created = await app.fetch(
      new Request("https://rights.test/v1/requests", {
        method: "POST",
        headers: { authorization: `Bearer ${createToken}`, "content-type": "application/json" },
        body: JSON.stringify({ companyId: "board-company", type: "access", token })
      }),
      bindings
    );
    const { request } = (await created.json()) as { request: { id: string } };
    const eventToken = await tokenFor("board-pack-user");
    const appended = await app.fetch(
      new Request(`https://rights.test/v1/requests/${request.id}/events`, {
        method: "POST",
        headers: { authorization: `Bearer ${eventToken}`, "content-type": "application/json" },
        body: JSON.stringify({ event: "sent", at, c: commitment })
      }),
      bindings
    );
    expect(appended.status).toBe(201);
    const { receipt } = (await appended.json()) as { receipt: never };
    const pack = buildBoardPack({
      request: { id: request.id, type: "access" },
      timeline: [{ event: "sent", at }],
      messages: [{ name: "Initial access request", raw, salt, receipt }],
      verifierKey
    });
    expect(verifyBoardPack(pack, verifierKey).ok).toBe(true);
  });

  it("rejects an early grievance without appending a log entry", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("grievance-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-c", type: "grievance", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const response = await authorizedFetch("grievance-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({
        event: "grievance_sent",
        at: Math.floor(Date.now() / 1000),
        c: "cd".repeat(32),
        penaltyAcknowledged: true
      })
    });
    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({ error: "invalid_transition" });
  });

  it("requires a prior reply and explicit penalty acknowledgement before grievance", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("penalty-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-penalty", type: "access", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const at = Math.floor(Date.now() / 1000);
    for (const [event, eventAt] of [
      ["sent", at],
      ["reply", at + 1]
    ] as const) {
      const result = await authorizedFetch("penalty-user", `/v1/requests/${request.id}/events`, {
        method: "POST",
        body: JSON.stringify({ event, at: eventAt, c: "cd".repeat(32) })
      });
      expect(result.status).toBe(201);
    }
    const grievance = await authorizedFetch("penalty-user", `/v1/requests/${request.id}/events`, {
      method: "POST",
      body: JSON.stringify({ event: "grievance_sent", at: at + 2, c: "cd".repeat(32) })
    });
    expect(grievance.status).toBe(409);
    expect(await grievance.json()).toEqual({ error: "invalid_transition" });
  });

  it("erases user records while retaining only the public transparency log", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("delete-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-delete", type: "access", token })
    });
    const { request } = (await created.json()) as { request: { id: string } };
    const removed = await authorizedFetch("delete-user", "/v1/me", { method: "DELETE" });
    expect(removed.status).toBe(200);
    expect(((await removed.json()) as { message: string }).message).toContain("log hashes");
    const lookup = await authorizedFetch("delete-user", `/v1/requests/${request.id}`);
    expect(lookup.status).toBe(404);
  });

  it("does not overwrite a reply with a stale deadline transition", async () => {
    const token = newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)));
    const created = await authorizedFetch("deadline-race-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({ companyId: "company-deadline-race", type: "access", token })
    });
    const { request } = (await created.json()) as {
      request: { id: string; state: import("@driped/rights").RightsState };
    };
    const db = (env as unknown as Env).DB;
    const replied = { ...request.state, status: "replied" as const };
    await updateState("deadline-race-user", request.id, replied, Math.floor(Date.now() / 1000), db);
    const committed = await commitDeadlineEvent(
      "deadline-race-user",
      request.id,
      "no_reply",
      replied.replyBy ?? Math.floor(Date.now() / 1000),
      "sent",
      (await getRequest("deadline-race-user", request.id, db))!.version,
      { ...replied, status: "no_reply" },
      Math.floor(Date.now() / 1000),
      db
    );
    expect(committed).toBe(false);
    expect((await getRequest("deadline-race-user", request.id, db))?.state.status).toBe("replied");
  });

  it("rejects JSON bodies beyond the 32 KiB limit", async () => {
    const token = await tokenFor("size-user");
    const response = await app.fetch(
      new Request("https://rights.test/v1/directory/lookup", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({ domains: ["example.com"], padding: "x".repeat(33_000) })
      }),
      requestEnv()
    );
    expect(response.status).toBe(413);
    expect(await response.json()).toEqual({ error: "body_too_large" });
  });

  it("exposes only verified entries in the cached public directory export", async () => {
    const response = await app.fetch(
      new Request("https://rights.test/v1/directory/export"),
      requestEnv()
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("public, max-age=3600");
    expect(await response.json()).toEqual({ entries: [] });
  });

  it("requires the admin secret and matches exact or child domains", async () => {
    const entry = {
      id: "review-entry",
      company: "Example Co",
      domains: ["example.com"],
      channel: { type: "email", value: "privacy@example.invalid" },
      identifier: { kind: "email", hint: "privacy@…" },
      sourceUrl: "https://example.com/privacy",
      lastChecked: new Date().toISOString(),
      status: "verified"
    };
    const missingSecret = await app.fetch(
      new Request("https://rights.test/v1/admin/directory", {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-secret": "test-admin-secret" },
        body: JSON.stringify({ entry })
      }),
      { ...requestEnv(), ADMIN_SECRET: "" }
    );
    expect(missingSecret.status).toBe(404);
    const created = await app.fetch(
      new Request("https://rights.test/v1/admin/directory", {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-secret": "test-admin-secret" },
        body: JSON.stringify({ entry })
      }),
      requestEnv()
    );
    expect(created.status).toBe(200);
    const lookup = await authorizedFetch("directory-user", "/v1/directory/lookup", {
      method: "POST",
      body: JSON.stringify({ domains: ["portal.example.com"] })
    });
    expect(lookup.status).toBe(200);
    expect(((await lookup.json()) as { entries: unknown[] }).entries).toHaveLength(1);
  });

  it("moves a directory entry to needs_recheck after three distinct flags", async () => {
    const entry = {
      id: "flag-entry",
      company: "Example Co",
      domains: ["flagged.example"],
      channel: { type: "web_form", value: "https://flagged.example/privacy" },
      identifier: { kind: "account_id", hint: "Account number" },
      sourceUrl: "https://flagged.example/privacy",
      lastChecked: new Date().toISOString(),
      status: "verified"
    };
    await app.fetch(
      new Request("https://rights.test/v1/admin/directory", {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-secret": "test-admin-secret" },
        body: JSON.stringify({ entry })
      }),
      requestEnv()
    );
    for (const userId of ["flag-a", "flag-b", "flag-c"]) {
      const result = await authorizedFetch(userId, "/v1/directory/flags", {
        method: "POST",
        body: JSON.stringify({
          entryId: "flag-entry",
          reason: "wrong_identifier",
          note: "Contact details changed"
        })
      });
      expect(result.status).toBe(201);
    }
    const repeat = await authorizedFetch("flag-a", "/v1/directory/flags", {
      method: "POST",
      body: JSON.stringify({
        entryId: "flag-entry",
        reason: "wrong_identifier",
        note: "Contact details changed"
      })
    });
    expect(repeat.status).toBe(429);
    const verifiedExport = await app.fetch(
      new Request("https://rights.test/v1/directory/export"),
      requestEnv()
    );
    expect(((await verifiedExport.json()) as { entries: unknown[] }).entries).toHaveLength(0);
    const lookup = await authorizedFetch("directory-user", "/v1/directory/lookup", {
      method: "POST",
      body: JSON.stringify({ domains: ["flagged.example"], includeUnverified: true })
    });
    expect(
      ((await lookup.json()) as { entries: Array<{ status: string }> }).entries[0]?.status
    ).toBe("needs_recheck");
  });

  it("enforces the unauthenticated per-IP limit", async () => {
    for (let index = 0; index < 120; index += 1) {
      const response = await app.fetch(
        new Request("https://rights.test/v1/log/key", {
          headers: { "cf-connecting-ip": "203.0.113.190" }
        }),
        requestEnv()
      );
      expect(response.status).toBe(200);
    }
    const limited = await app.fetch(
      new Request("https://rights.test/v1/log/key", {
        headers: { "cf-connecting-ip": "203.0.113.190" }
      }),
      requestEnv()
    );
    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ error: "rate_limited", retryAfter: expect.any(Number) });
  }, 120_000);

  it("enforces the per-user write limit on rapid request creation", async () => {
    for (let index = 0; index < 60; index += 1) {
      const response = await authorizedFetch("write-limit-user", "/v1/requests", {
        method: "POST",
        body: JSON.stringify({
          companyId: `company-limit-${index}`,
          type: "access",
          token: newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)))
        })
      });
      expect(response.status).toBe(201);
    }
    const limited = await authorizedFetch("write-limit-user", "/v1/requests", {
      method: "POST",
      body: JSON.stringify({
        companyId: "company-limit-final",
        type: "access",
        token: newRequestToken((length) => crypto.getRandomValues(new Uint8Array(length)))
      })
    });
    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ error: "rate_limited", retryAfter: expect.any(Number) });
  }, 120_000);

  it("can start a configured Miniflare DeadlineWorkflow instance", async () => {
    const workflows = (env as unknown as Env).DEADLINES;
    const instance = await workflows.create({
      id: `rights-workflow-smoke-${crypto.randomUUID()}`,
      params: { userId: "workflow-user", requestId: "missing-request" }
    });
    const status = await instance.status();
    expect(["queued", "running", "waiting", "complete"]).toContain(status.status);
  });
});
