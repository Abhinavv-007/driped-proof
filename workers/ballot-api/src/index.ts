import { Hono } from "hono";
import { securityTxtResponse } from "@driped/worker-kit";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { secureRandomBytes, validateManifest, type BallotManifest } from "@driped/ballot-crypto";
import { encodeBase64, encodeHex } from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { ElectionRoom } from "./room.js";
import type { Env } from "./types.js";
import {
  bearerToken,
  hasExactKeys,
  HttpFailure,
  isRecord,
  queryInteger,
  readJson
} from "./validation.js";

const app = new Hono<{ Bindings: Env }>();
app.get("/.well-known/security.txt", (context) => securityTxtResponse(context.req.raw));
const DEFAULT_ALLOWED_ORIGIN = "https://vote.driped.in";
const textEncoder = new TextEncoder();
type AppContext = Context<{ Bindings: Env }>;

function allowedOrigins(env: Env): Set<string> {
  return new Set(
    (env.ALLOWED_ORIGINS ?? DEFAULT_ALLOWED_ORIGIN)
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean)
  );
}

function currentTimestamp(env: Env): number {
  if (env.ENVIRONMENT === "test" && env.TEST_NOW !== undefined) {
    const testNow = Number(env.TEST_NOW);
    if (Number.isSafeInteger(testNow) && testNow >= 0) return testNow;
  }
  return Math.floor(Date.now() / 1000);
}

function setSecurityHeaders(context: AppContext): void {
  context.header("cache-control", "no-store");
  context.header(
    "content-security-policy",
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  );
  context.header("referrer-policy", "no-referrer");
  context.header("strict-transport-security", "max-age=63072000; includeSubDomains");
  context.header("x-content-type-options", "nosniff");
  context.header("x-frame-options", "DENY");
}

function setCorsHeaders(context: AppContext, origin: string): void {
  context.header("access-control-allow-origin", origin);
  context.header("access-control-allow-methods", "GET, POST, OPTIONS");
  context.header("access-control-allow-headers", "Authorization, Content-Type");
  context.header("vary", "Origin");
}

function testProofFault(context: AppContext, fault: string): boolean {
  return context.env.ENVIRONMENT === "test" && context.req.header("x-test-proof-fault") === fault;
}

function apiError(context: AppContext, status: number, code: string): Response {
  return context.json({ error: code }, status as ContentfulStatusCode);
}

function roomResponse<T>(
  context: AppContext,
  result: { ok: true; status: number; value: T } | { ok: false; status: number; error: string },
  statusOverride?: number
): Response {
  if (!result.ok) return apiError(context, result.status, result.error);
  return context.json(result.value, (statusOverride ?? result.status) as ContentfulStatusCode);
}

function token(): string {
  return encodeBase64(secureRandomBytes(32))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
}

function tokenDigest(value: string): string {
  return encodeHex(sha256(textEncoder.encode(value)));
}

function generateTokens(trustees: number): {
  organizerToken: string;
  trusteeTokens: string[];
  credentialToken: string;
  digests: Array<{ role: "organizer" | "trustee" | "credential"; index: number; digest: string }>;
} {
  const organizerToken = token();
  const trusteeTokens = Array.from({ length: trustees }, () => token());
  const credentialToken = token();
  return {
    organizerToken,
    trusteeTokens,
    credentialToken,
    digests: [
      { role: "organizer", index: 0, digest: tokenDigest(organizerToken) },
      ...trusteeTokens.map((value, index) => ({
        role: "trustee" as const,
        index: index + 1,
        digest: tokenDigest(value)
      })),
      { role: "credential", index: 0, digest: tokenDigest(credentialToken) }
    ]
  };
}

async function verifyTurnstile(secret: string, response: string, remoteIp: string | undefined) {
  try {
    const form = new URLSearchParams({ secret, response });
    if (remoteIp !== undefined) form.set("remoteip", remoteIp);
    const result = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: form
    });
    if (!result.ok) return false;
    const body = (await result.json()) as { success?: unknown };
    return body.success === true;
  } catch {
    return false;
  }
}

async function readPost(context: AppContext) {
  return readJson(context.req.raw);
}

function methodNotAllowed(context: AppContext, allowed: string): Response {
  context.header("allow", allowed);
  return apiError(context, 405, "method_not_allowed");
}

app.use("*", async (context, next) => {
  const origin = context.req.header("Origin");
  const allowlist = allowedOrigins(context.env);
  if (origin !== undefined && !allowlist.has(origin)) {
    setSecurityHeaders(context);
    return apiError(context, 403, "origin_not_allowed");
  }
  await next();
  setSecurityHeaders(context);
  if (origin !== undefined) setCorsHeaders(context, origin);
});

app.options("*", (context) => context.body(null, 204));

app.all("/v1/elections", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const secret = context.env.TURNSTILE_SECRET;
  const requiredKeys = secret === undefined ? ["manifest"] : ["cf-turnstile-response", "manifest"];
  if (!isRecord(value) || !hasExactKeys(value, requiredKeys)) {
    throw new HttpFailure(400, "invalid_body");
  }
  let manifest: BallotManifest;
  try {
    validateManifest(value.manifest);
    manifest = value.manifest;
    if (manifest.closes < currentTimestamp(context.env) - 60) {
      throw new TypeError("Election close time has passed");
    }
  } catch {
    throw new HttpFailure(400, "invalid_manifest");
  }
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(manifest.id));
  if (await room.isInitialized()) return apiError(context, 409, "id_taken");
  if (secret !== undefined) {
    const turnstileResponse = value["cf-turnstile-response"];
    if (
      typeof turnstileResponse !== "string" ||
      !(await verifyTurnstile(secret, turnstileResponse, context.req.header("cf-connecting-ip")))
    ) {
      return apiError(context, 403, "turnstile_failed");
    }
  }
  const tokens = generateTokens(manifest.trustees.n);
  const initialized = await room.initialize(
    manifest,
    tokens.digests,
    testProofFault(context, "publish-then-throw"),
    testProofFault(context, "before-publish")
  );
  const response = {
    organizerToken: tokens.organizerToken,
    trusteeTokens: tokens.trusteeTokens,
    credentialToken: tokens.credentialToken
  };
  if (!initialized.ok) {
    if (initialized.status === 503 && initialized.error === "log_unavailable") {
      return context.json({ ...response, logPending: true }, 202);
    }
    return apiError(context, initialized.status, initialized.error);
  }
  return context.json(response, 201);
});

app.all("/v1/elections/:id", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.election(testProofFault(context, "before-publish")));
});

app.all("/v1/elections/:id/board", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const from = queryInteger(context.req.query("from"), 0);
  const limit = queryInteger(context.req.query("limit"), 200);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.board(from, limit));
});

app.all("/v1/elections/:id/export", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  const exported = await room.exportBundle();
  if (!exported.ok) return apiError(context, exported.status, exported.error);
  return context.body(exported.value, 200, {
    "content-type": "application/json; charset=utf-8"
  });
});

app.all("/v1/elections/:id/aggregates", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.aggregates());
});

app.all("/v1/elections/:id/ballots/:tracker", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.ballot(context.req.param("tracker")));
});

app.all("/v1/elections/:id/entries/:index/receipt", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const value = context.req.param("index");
  const index = /^\d+$/u.test(value) ? Number(value) : Number.NaN;
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.entryReceipt(index));
});

app.all("/v1/elections/:id/credentials/:credential/last", async (context) => {
  if (context.req.method !== "GET") return methodNotAllowed(context, "GET, OPTIONS");
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.lastTracker(context.req.param("credential")));
});

app.all("/v1/elections/:id/trustee-commit", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.trusteeCommit(bearerToken(context.req.raw), value));
});

app.all("/v1/elections/:id/trustee-shares", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.trusteeShares(bearerToken(context.req.raw), value));
});

app.all("/v1/elections/:id/credentials", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.credentials(bearerToken(context.req.raw), value));
});

app.all("/v1/elections/:id/open", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(
    context,
    await room.open(
      bearerToken(context.req.raw),
      value,
      testProofFault(context, "publish-then-throw"),
      testProofFault(context, "before-publish")
    )
  );
});

app.all("/v1/elections/:id/cast", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value, bytes } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(
    context,
    await room.cast(
      value,
      bytes,
      context.req.header("cf-connecting-ip") ?? "unknown",
      testProofFault(context, "publish-then-throw"),
      testProofFault(context, "before-publish")
    )
  );
});

app.all("/v1/elections/:id/close", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(
    context,
    await room.close(
      bearerToken(context.req.raw),
      value,
      testProofFault(context, "publish-then-throw"),
      testProofFault(context, "before-publish")
    )
  );
});

app.all("/v1/elections/:id/partial-decrypt", async (context) => {
  if (context.req.method !== "POST") return methodNotAllowed(context, "POST, OPTIONS");
  const { value } = await readPost(context);
  const room = context.env.ROOMS.get(context.env.ROOMS.idFromName(context.req.param("id")));
  return roomResponse(context, await room.partialDecrypt(bearerToken(context.req.raw), value));
});

app.notFound((context) => apiError(context, 404, "not_found"));
app.onError((error, context) => {
  setSecurityHeaders(context);
  const origin = context.req.header("Origin");
  if (origin !== undefined && allowedOrigins(context.env).has(origin)) {
    setCorsHeaders(context, origin);
  }
  if (error instanceof HttpFailure) return apiError(context, error.status, error.code);
  return apiError(context, 500, "internal_error");
});

export { ElectionRoom };
export default { fetch: app.fetch };
