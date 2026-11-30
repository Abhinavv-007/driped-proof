import { WorkerEntrypoint } from "cloudflare:workers";
import { Hono } from "hono";
import { securityTxtResponse } from "@driped/worker-kit";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  decodeEntry,
  decodeBase64,
  decodeHex,
  encodeBase64,
  equalBytes,
  entryBundlePath,
  inclusionProofFromTiles,
  parseCheckpoint,
  parseEntryBundle,
  consistencyProofFromTiles,
  type Receipt,
  type TileReader
} from "@driped/proof";
import { originPath, resolveOriginPath } from "./origins.js";
import { isValidTileResourcePath } from "./resource-path.js";
import { verifierKeyForOrigin } from "./keys.js";
import { Registry } from "./registry.js";
import { Sequencer } from "./sequencer.js";
import type { Env } from "./types.js";
import { runScheduled } from "./cron.js";
import {
  budgetPercentages,
  freshBudgetState,
  r2BudgetLimits,
  usageUnknownBudget,
  type R2BudgetState
} from "./r2-budget.js";

const DEFAULT_PUBLIC_BASE = "https://proof.driped.in";
const R2_BUDGET_CACHE_MS = 30_000;

const budgetCache = new WeakMap<Env, { state: R2BudgetState; expiresAt: number }>();

function registryStub(env: Env): DurableObjectStub<Registry> {
  return env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
}

async function budget(env: Env): Promise<R2BudgetState> {
  const now = Date.now();
  const cached = budgetCache.get(env);
  let state: R2BudgetState;
  if (env.ENVIRONMENT !== "test" && cached !== undefined && now < cached.expiresAt) {
    state = cached.state;
  } else {
    try {
      state = await registryStub(env).getR2Budget();
    } catch {
      state = usageUnknownBudget();
    }
    if (env.ENVIRONMENT !== "test") {
      budgetCache.set(env, { state, expiresAt: now + R2_BUDGET_CACHE_MS });
    }
  }
  return freshBudgetState(state, env, now);
}

function sequencerStub(env: Env, origin: string): DurableObjectStub<Sequencer> {
  return env.SEQUENCER.get(env.SEQUENCER.idFromName(origin));
}

function base64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function fromBase64Url(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) return null;
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  try {
    return decodeBase64(`${base64}${"=".repeat((4 - (base64.length % 4)) % 4)}`);
  } catch {
    return null;
  }
}

function readTokenKey(env: Env): Uint8Array {
  const key = decodeHex(env.READ_TOKEN_KEY);
  if (key.length < 32) throw new Error("READ_TOKEN_KEY must contain at least 32 bytes of hex");
  return key;
}

function readTokenSignature(env: Env, origin: string, pathPrefix: string, exp: string): Uint8Array {
  return hmac(
    sha256,
    readTokenKey(env),
    new TextEncoder().encode(`${origin}|${pathPrefix}|${exp}`)
  );
}

function hasValidReadToken(
  request: Request,
  env: Env,
  origin: string,
  pathPrefix: string
): boolean {
  const url = new URL(request.url);
  const exp = url.searchParams.get("exp");
  const signature = url.searchParams.get("sig");
  if (exp === null || signature === null || !/^[0-9]{1,12}$/u.test(exp)) return false;
  const expiry = Number(exp);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expiry) || expiry <= now || expiry > now + 3600) return false;
  const supplied = fromBase64Url(signature);
  if (supplied === null) return false;
  const expected = readTokenSignature(env, origin, pathPrefix, exp);
  return equalBytes(supplied, expected);
}

function addSecurityHeaders(response: Response, method: string, isPublic = false): Response {
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "no-referrer");
  headers.set("content-security-policy", "default-src 'none'");
  headers.set("strict-transport-security", "max-age=63072000; includeSubDomains");
  if (isPublic) {
    headers.set("access-control-allow-origin", "*");
    headers.set("access-control-allow-methods", "GET, HEAD");
  }
  return new Response(method === "HEAD" ? null : response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function notFound(): Response {
  return new Response("Not found", { status: 404 });
}

function tileReader(env: Env, prefix: string): TileReader {
  return {
    async readTiles(paths) {
      const objects = await Promise.all(paths.map((path) => env.TILES.get(`${prefix}/${path}`)));
      return Promise.all(
        objects.map(async (object) => {
          if (object === null) throw new Error("A required hash tile is missing");
          return new Uint8Array(await object.arrayBuffer());
        })
      );
    }
  };
}

async function latestCheckpoint(env: Env, origin: string): Promise<string> {
  const object = await env.TILES.get(`${originPath(origin)}/checkpoint`);
  if (object === null) throw new Error("Checkpoint does not exist");
  return new TextDecoder().decode(await object.arrayBuffer());
}

async function serveRead(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname;
  if (pathname === "/healthz") return Response.json({ ok: true });
  if (pathname === "/logs") {
    const origins = await registryStub(env).listOrigins();
    const logs = origins
      .filter((origin) => origin.visibility === "public")
      .map((origin) => ({
        origin: origin.origin,
        vkey: verifierKeyForOrigin(origin.origin, env),
        size: origin.size.toString(),
        root: encodeBase64(origin.root)
      }));
    return Response.json(logs);
  }
  if (pathname === "/alerts") {
    return Response.json(await registryStub(env).listPublicAlerts());
  }
  if (pathname.includes("%2f") || pathname.includes("%2F")) return notFound();
  const resolved = resolveOriginPath(pathname);
  if (
    resolved === null ||
    (resolved.resourcePath !== "checkpoint" && !isValidTileResourcePath(resolved.resourcePath))
  ) {
    return notFound();
  }
  if (
    resolved.visibility === "private" &&
    !hasValidReadToken(request, env, resolved.origin, resolved.pathPrefix)
  ) {
    return notFound();
  }
  const currentBudget = await budget(env);
  if (currentBudget.readsFrozen) {
    return Response.json(
      { error: "read_quota_reached" },
      { status: 503, headers: { "retry-after": "3600" } }
    );
  }
  const cacheable =
    request.method === "GET" &&
    resolved.visibility === "public" &&
    resolved.resourcePath !== "checkpoint" &&
    !resolved.resourcePath.includes(".p/");
  const tileCache = (caches as unknown as { default: Cache }).default;
  if (cacheable) {
    const cached = await tileCache.match(request);
    if (cached !== undefined) return cached;
  }
  const object = await env.TILES.get(`${resolved.pathPrefix}/${resolved.resourcePath}`);
  if (object === null) return notFound();
  const headers = new Headers();
  const cacheControl = object.httpMetadata?.cacheControl;
  if (resolved.visibility === "private") headers.set("cache-control", "private, no-store");
  else if (cacheControl !== undefined) headers.set("cache-control", cacheControl);
  else if (resolved.resourcePath === "checkpoint")
    headers.set("cache-control", "public, max-age=2, no-transform");
  else headers.set("cache-control", "public, max-age=31536000, immutable");
  if (object.httpMetadata?.contentType !== undefined) {
    headers.set("content-type", object.httpMetadata.contentType);
  } else if (resolved.resourcePath === "checkpoint") {
    headers.set("content-type", "text/plain; charset=utf-8");
  } else {
    headers.set("content-type", "application/octet-stream");
  }
  const response = new Response(request.method === "HEAD" ? null : object.body, { headers });
  if (cacheable) await tileCache.put(request, response.clone());
  return response;
}

const app = new Hono<{ Bindings: Env }>();
app.get("/.well-known/security.txt", (context) => securityTxtResponse(context.req.raw));
app.get("/v1/budget", async (context) => {
  const state = await budget(context.env);
  const percentages = budgetPercentages(state, r2BudgetLimits(context.env));
  return addSecurityHeaders(
    Response.json({
      writesFrozen: state.writesFrozen,
      readsFrozen: state.readsFrozen,
      reasons: state.reasons,
      ...percentages,
      checkedAt: state.checkedAt
    }),
    context.req.raw.method,
    true
  );
});
app.on(["GET", "HEAD"], "*", async (context) => {
  const pathname = new URL(context.req.raw.url).pathname;
  const resolved = resolveOriginPath(pathname);
  const isPublic =
    pathname === "/healthz" ||
    pathname === "/logs" ||
    pathname === "/alerts" ||
    resolved?.visibility === "public";
  try {
    return addSecurityHeaders(
      await serveRead(context.req.raw, context.env),
      context.req.raw.method,
      isPublic
    );
  } catch {
    return addSecurityHeaders(
      new Response("Internal error", { status: 500 }),
      context.req.raw.method
    );
  }
});
app.all("*", (context) =>
  addSecurityHeaders(new Response("Method not allowed", { status: 405 }), context.req.raw.method)
);

export class ProofCore extends WorkerEntrypoint<Env> {
  private validateAppend(origin: string, entries: Uint8Array[]): void {
    originPath(origin);
    if (!Array.isArray(entries) || entries.length > 1_000) {
      throw new Error("append accepts at most 1000 entries");
    }
    for (const entry of entries) {
      if (!(entry instanceof Uint8Array) || entry.length >= 65_536) {
        throw new Error("Entries must be byte arrays shorter than 64 KiB");
      }
      decodeEntry(entry);
    }
  }

  async append(origin: string, entries: Uint8Array[]): Promise<Receipt[]> {
    this.validateAppend(origin, entries);
    const currentBudget = await budget(this.env);
    if (currentBudget.writesFrozen) throw new Error("storage_quota_reached");
    if (currentBudget.readsFrozen) throw new Error("read_quota_reached");
    const indices = await sequencerStub(this.env, origin).enqueue(origin, entries);
    return Promise.all(indices.map((index) => this.receipt(origin, Number(index))));
  }

  async testAppendError(origin: string, entries: Uint8Array[]): Promise<string | null> {
    if (this.env.ENVIRONMENT !== "test") throw new Error("Proof Core test hooks are disabled");
    try {
      await this.append(origin, entries);
      return null;
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
  }

  async appendAsync(origin: string, entries: Uint8Array[]): Promise<string[]> {
    this.validateAppend(origin, entries);
    if ((await budget(this.env)).writesFrozen) throw new Error("storage_quota_reached");
    return sequencerStub(this.env, origin).enqueueAsync(origin, entries);
  }

  async r2Budget(): Promise<R2BudgetState> {
    return budget(this.env);
  }

  async alerts(origin: string): Promise<import("./types.js").RegistryAlert[]> {
    originPath(origin);
    return registryStub(this.env).listAlerts(origin);
  }

  async receipt(origin: string, index: number): Promise<Receipt> {
    if ((await budget(this.env)).readsFrozen) throw new Error("read_quota_reached");
    const prefix = originPath(origin);
    if (!Number.isSafeInteger(index) || index < 0) throw new Error("Invalid receipt index");
    const checkpoint = await latestCheckpoint(this.env, origin);
    const parsed = parseCheckpoint(checkpoint);
    const bigintIndex = BigInt(index);
    if (bigintIndex >= parsed.size) throw new Error("Receipt index is outside the checkpoint tree");
    const bundleIndex = bigintIndex / 256n;
    const bundleStart = bundleIndex * 256n;
    const bundleWidth = Number(parsed.size - bundleStart < 256n ? parsed.size - bundleStart : 256n);
    const bundleObject = await this.env.TILES.get(
      `${prefix}/${entryBundlePath(bundleIndex, bundleWidth < 256 ? bundleWidth : undefined)}`
    );
    if (bundleObject === null) throw new Error("Entry bundle is missing");
    const bundle = parseEntryBundle(new Uint8Array(await bundleObject.arrayBuffer()), bundleWidth);
    const entry = bundle[Number(bigintIndex % 256n)];
    if (entry === undefined) throw new Error("Entry is missing from its bundle");
    const proof = await inclusionProofFromTiles(
      bigintIndex,
      parsed.size,
      tileReader(this.env, prefix)
    );
    return {
      v: 1,
      origin,
      index,
      entry: encodeBase64(entry),
      checkpoint,
      proof: proof.map(encodeBase64)
    };
  }

  async consistency(
    origin: string,
    oldSize: bigint
  ): Promise<{ checkpoint: string; proof: string[] }> {
    if ((await budget(this.env)).readsFrozen) throw new Error("read_quota_reached");
    const prefix = originPath(origin);
    if (oldSize < 0n) throw new Error("Invalid old tree size");
    const checkpoint = await latestCheckpoint(this.env, origin);
    const parsed = parseCheckpoint(checkpoint);
    const proof = await consistencyProofFromTiles(
      oldSize,
      parsed.size,
      tileReader(this.env, prefix)
    );
    return { checkpoint, proof: proof.map(encodeBase64) };
  }

  signReadUrl(origin: string, ttlSeconds: number): string {
    const prefix = originPath(origin);
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 3600) {
      throw new Error("Read URL lifetime must be between 1 and 3600 seconds");
    }
    const exp = String(Math.floor(Date.now() / 1000) + ttlSeconds);
    const signature = base64Url(readTokenSignature(this.env, origin, prefix, exp));
    const base = (this.env.PUBLIC_BASE ?? DEFAULT_PUBLIC_BASE).replace(/\/+$/u, "");
    return `${base}/${prefix}/checkpoint?exp=${exp}&sig=${signature}`;
  }

  verifierKey(origin: string): string {
    return verifierKeyForOrigin(origin, this.env);
  }
}

export { Registry, Sequencer };
export default {
  fetch: app.fetch,
  scheduled: runScheduled
};
