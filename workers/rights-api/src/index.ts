import {
  applyEvent,
  canOpen,
  initialRightsState,
  parseRequestToken,
  RIGHTS_ORIGIN,
  rightsEntry,
  type RightsEvent,
  type RightsState,
  type RightType
} from "@driped/rights";
import {
  bearerToken,
  buildSecurityHeaders,
  hasExactKeys,
  HttpFailure,
  integer,
  isRecord,
  objectString,
  readJson,
  securityTxtResponse,
  safeEqual,
  verifyFirebaseToken
} from "@driped/worker-kit";
import { Hono } from "hono";
import {
  addDirectoryFlag,
  commitEvent,
  createRequest,
  deleteRequest,
  deleteSubscription,
  deleteUserData,
  getRequest,
  getStoredEvent,
  listDirectory,
  listRequests,
  reserveEvent,
  revertEvent,
  upsertDirectoryEntry,
  upsertSubscription
} from "./data.js";
import { allowedPushEndpoint } from "./web-push.js";
import type { DirectoryEntry, Env, RequestRow } from "./types.js";
import type { ContentfulStatusCode } from "hono/utils/http-status";

const app = new Hono<{ Bindings: Env }>();
app.get("/.well-known/security.txt", (context) => securityTxtResponse(context.req.raw));
const rightTypes: readonly RightType[] = [
  "access",
  "correction",
  "erasure",
  "withdrawal",
  "nomination",
  "grievance"
];
const cEvents = new Set(["sent", "reply", "grievance_sent", "form_submitted", "closed"]);
const publicEvents = new Set([
  "sent",
  "reply",
  "grievance_sent",
  "form_submitted",
  "grievance_answered",
  "board_ready",
  "closed"
]);

function allowedOrigins(env: Env): Set<string> {
  return new Set(
    (env.ALLOWED_ORIGINS ?? "https://driped.in,https://www.driped.in")
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean)
  );
}

function requestIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "unknown";
}

async function consumeLimit(env: Env, scope: string, key: string, limit: number): Promise<void> {
  const id = env.LIMITS.idFromName(scope);
  const response = await env.LIMITS.get(id).fetch("https://limits/check", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ key, limit })
  });
  if (!response.ok) throw new HttpFailure(503, "rate_limiter_unavailable");
  const result: unknown = await response.json();
  if (!isRecord(result) || result.allowed !== true) {
    const retryAfter = isRecord(result) && integer(result.retryAfter, 1) ? result.retryAfter : 60;
    throw new HttpFailure(429, "rate_limited", retryAfter);
  }
}

async function peekLimit(env: Env, scope: string, key: string, limit: number): Promise<void> {
  const id = env.LIMITS.idFromName(scope);
  const response = await env.LIMITS.get(id).fetch("https://limits/peek", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ key, limit })
  });
  if (!response.ok) throw new HttpFailure(503, "rate_limiter_unavailable");
  const result: unknown = await response.json();
  if (!isRecord(result) || result.allowed !== true) {
    const retryAfter = isRecord(result) && integer(result.retryAfter, 1) ? result.retryAfter : 60;
    throw new HttpFailure(429, "rate_limited", retryAfter);
  }
}

async function authenticate(request: Request, env: Env, write: boolean): Promise<string | null> {
  const ipScope = `ip:${requestIp(request)}`;
  await peekLimit(env, ipScope, "auth-fail", 30);
  const token = bearerToken(request);
  if (token === null) {
    await consumeLimit(env, ipScope, "auth-fail", 30);
    return null;
  }
  const userId = await verifyFirebaseToken(token, env);
  if (userId === null) {
    await consumeLimit(env, ipScope, "auth-fail", 30);
    return null;
  }
  await consumeLimit(env, `user:${userId}`, write ? "writes" : "reads", write ? 60 : 300);
  return userId;
}

async function limitPublicRequest(request: Request, env: Env): Promise<void> {
  await consumeLimit(env, `ip:${requestIp(request)}`, "requests", 120);
}

function publicRequest(row: RequestRow & { events?: unknown[] }): Record<string, unknown> {
  return {
    id: row.id,
    companyId: row.companyId,
    type: row.type,
    token: row.token,
    state: row.state,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    ...(row.events === undefined ? {} : { events: row.events })
  };
}

function validDomain(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 253 &&
    value.includes(".") &&
    value === value.toLowerCase() &&
    /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/u.test(
      value
    )
  );
}

function directoryMatches(entry: DirectoryEntry, domains: readonly string[]): boolean {
  return entry.domains.some((base) =>
    domains.some((domain) => domain === base || domain.endsWith(`.${base}`))
  );
}

function parseDirectoryEntry(value: unknown): DirectoryEntry {
  if (
    !isRecord(value) ||
    !hasExactKeys(value, [
      "id",
      "company",
      "domains",
      "channel",
      "identifier",
      "sourceUrl",
      "lastChecked",
      "status"
    ]) ||
    !Array.isArray(value.domains) ||
    value.domains.length < 1 ||
    value.domains.length > 100 ||
    !value.domains.every(validDomain) ||
    !isRecord(value.channel) ||
    !hasExactKeys(value.channel, ["type", "value"]) ||
    !isRecord(value.identifier) ||
    !hasExactKeys(value.identifier, ["kind", "hint"])
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const id = objectString(value, "id", 128);
  const company = objectString(value, "company", 200);
  const sourceUrl = objectString(value, "sourceUrl", 2048);
  const lastChecked = objectString(value, "lastChecked", 40);
  const source = new URL(sourceUrl);
  if (
    source.protocol !== "https:" ||
    source.username !== "" ||
    source.password !== "" ||
    !Number.isFinite(Date.parse(lastChecked)) ||
    !["unverified", "verified", "needs_recheck"].includes(String(value.status)) ||
    !["email", "web_form", "in_app"].includes(String(value.channel.type)) ||
    typeof value.channel.value !== "string" ||
    value.channel.value.length < 1 ||
    value.channel.value.length > 1000 ||
    !["email", "mobile", "account_id"].includes(String(value.identifier.kind)) ||
    typeof value.identifier.hint !== "string" ||
    value.identifier.hint.length > 200
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  return {
    id,
    company,
    domains: [...new Set(value.domains)],
    channel: {
      type: value.channel.type as DirectoryEntry["channel"]["type"],
      value: value.channel.value
    },
    identifier: {
      kind: value.identifier.kind as DirectoryEntry["identifier"]["kind"],
      hint: value.identifier.hint
    },
    sourceUrl,
    lastChecked,
    status: value.status as DirectoryEntry["status"]
  };
}

function eventFromBody(
  event: string,
  at: number,
  body: Record<string, unknown>,
  state: RightsState
): RightsEvent {
  switch (event) {
    case "sent":
      return { type: "sent", at, replyDays: state.replyDays ?? 30 };
    case "form_submitted":
      return { type: "form_submitted", at, replyDays: state.replyDays ?? 30 };
    case "reply":
      return {
        type: "reply",
        at,
        ...(body.receivedAt === undefined ? {} : { receivedAt: body.receivedAt as number })
      };
    case "grievance_sent":
      return { type: "grievance_sent", at, penaltyAcknowledged: body.penaltyAcknowledged === true };
    case "grievance_answered":
      return {
        type: "grievance_answered",
        at,
        unsatisfactory: body.unsatisfactory === true,
        ...(body.receivedAt === undefined ? {} : { receivedAt: body.receivedAt as number })
      };
    case "board_ready":
      return { type: "board_ready", at, penaltyAcknowledged: body.penaltyAcknowledged === true };
    case "closed":
      return { type: "closed", at };
    default:
      throw new HttpFailure(400, "invalid_request");
  }
}

function entryKind(
  event: string
): "rights.sent" | "rights.form" | "rights.reply" | "rights.grievance" | "rights.closed" {
  switch (event) {
    case "sent":
      return "rights.sent";
    case "form_submitted":
      return "rights.form";
    case "reply":
      return "rights.reply";
    case "grievance_sent":
      return "rights.grievance";
    case "closed":
      return "rights.closed";
    default:
      throw new HttpFailure(400, "invalid_request");
  }
}

async function rescheduleDeadline(env: Env, userId: string, requestId: string): Promise<void> {
  const workflowId = `req-${requestId}`;
  try {
    const current = await env.DEADLINES.get(workflowId);
    try {
      await current.terminate();
    } catch {
      // The previous instance may already have finished.
    }
    await current.delete();
  } catch {
    // No instance exists yet.
  }
  try {
    await env.DEADLINES.create({ id: workflowId, params: { requestId, userId } });
  } catch {
    const current = await env.DEADLINES.get(workflowId);
    await current.restart();
  }
}

async function cancelDeadline(env: Env, requestId: string): Promise<void> {
  try {
    const instance = await env.DEADLINES.get(`req-${requestId}`);
    try {
      await instance.terminate();
    } catch {
      // Completed and already terminated instances need only be deleted.
    }
    await instance.delete();
  } catch {
    // No instance exists.
  }
}

app.use("*", async (context, next) => {
  const policy = buildSecurityHeaders(context.req.raw, allowedOrigins(context.env), {
    publicCachePaths: ["/v1/directory/export"]
  });
  policy.headers.forEach((value, name) => context.header(name, value));
  if (!policy.allowedOrigin) {
    return context.json({ error: "origin_not_allowed" }, 403);
  }
  await next();
});

app.options("*", (context) => context.body(null, 204));

app.onError((error, context) => {
  if (error instanceof HttpFailure) {
    return context.json(
      {
        error: error.code,
        ...(error.retryAfter === undefined ? {} : { retryAfter: error.retryAfter })
      },
      error.status as ContentfulStatusCode
    );
  }
  return context.json({ error: "internal_error" }, 500);
});

app.get("/v1/directory/export", async (context) => {
  await limitPublicRequest(context.req.raw, context.env);
  const entries = await listDirectory(null, false, context.env.DB);
  context.header("cache-control", "public, max-age=3600");
  return context.json({ entries });
});

app.post("/v1/directory/lookup", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, false);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const body = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    (!hasExactKeys(body, ["domains"]) && !hasExactKeys(body, ["domains", "includeUnverified"])) ||
    !Array.isArray(body.domains) ||
    body.domains.length < 1 ||
    body.domains.length > 200 ||
    !body.domains.every(validDomain) ||
    (body.includeUnverified !== undefined && typeof body.includeUnverified !== "boolean")
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const entries = await listDirectory(null, body.includeUnverified === true, context.env.DB);
  return context.json({
    entries: entries.filter((entry) => directoryMatches(entry, body.domains as string[]))
  });
});

app.post("/v1/directory/flags", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const body = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    !hasExactKeys(body, ["entryId", "reason", "note"]) ||
    typeof body.entryId !== "string" ||
    typeof body.reason !== "string" ||
    !["bounce", "use_form", "wrong_identifier", "other"].includes(body.reason) ||
    typeof body.note !== "string" ||
    body.note.length > 500
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const entryId = objectString(body, "entryId", 128);
  const entries = await listDirectory(null, true, context.env.DB);
  if (!entries.some((entry) => entry.id === entryId))
    return context.json({ error: "not_found" }, 404);
  const result = await addDirectoryFlag(
    userId,
    entryId,
    body.reason,
    body.note.replace(/[\p{Cc}]/gu, " ").trim(),
    Math.floor(Date.now() / 1000),
    context.env.DB
  );
  if (!result.accepted) {
    throw new HttpFailure(429, "rate_limited", result.retryAfter ?? 86400);
  }
  return context.json({ ok: true, distinctFlags: result.distinctUsers }, 201);
});

app.post("/v1/admin/directory", async (context) => {
  await limitPublicRequest(context.req.raw, context.env);
  if (!context.env.ADMIN_SECRET) return context.json({ error: "not_found" }, 404);
  if (!safeEqual(context.req.header("x-admin-secret") ?? "", context.env.ADMIN_SECRET)) {
    return context.json({ error: "unauthorized" }, 401);
  }
  const body = await readJson(context.req.raw);
  if (!isRecord(body) || !hasExactKeys(body, ["entry"])) {
    throw new HttpFailure(400, "invalid_request");
  }
  const entry = parseDirectoryEntry(body.entry);
  await upsertDirectoryEntry(null, entry, context.env.DB);
  return context.json({ ok: true }, 200);
});

app.get("/v1/requests", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, false);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const requests = await listRequests(userId, context.env.DB);
  return context.json({ requests: requests.map((request) => publicRequest(request)) });
});

app.post("/v1/requests", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const body = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    (!hasExactKeys(body, ["companyId", "type", "token"]) &&
      !hasExactKeys(body, ["companyId", "type", "token", "replyDays"])) ||
    typeof body.type !== "string" ||
    !rightTypes.includes(body.type as RightType) ||
    (body.replyDays !== undefined && (!integer(body.replyDays, 7) || body.replyDays > 90))
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const companyId = objectString(body, "companyId", 128);
  const tokenInput = objectString(body, "token", 32);
  let token: string;
  try {
    token = parseRequestToken(tokenInput);
  } catch {
    throw new HttpFailure(400, "invalid_token");
  }
  const existing = await listRequests(userId, context.env.DB);
  if (
    !canOpen(
      existing.map(({ companyId: company, type, state }) => ({
        companyId: company,
        type,
        status: state.status
      })),
      companyId,
      body.type as RightType
    )
  ) {
    throw new HttpFailure(409, "request_already_open");
  }
  const now = Math.floor(Date.now() / 1000);
  const state: RightsState = {
    ...initialRightsState(now, body.type as RightType),
    ...(body.replyDays === undefined ? {} : { replyDays: body.replyDays as number })
  };
  const id = crypto.randomUUID();
  try {
    await createRequest(
      userId,
      { id, companyId, type: body.type as RightType, token, state, now },
      context.env.DB
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (
      message.includes("requests_one_open_type") ||
      message.includes("requests.user_id, requests.company_id, requests.type")
    ) {
      throw new HttpFailure(409, "request_already_open");
    }
    if (
      message.includes("requests_user_token") ||
      message.includes("requests.user_id, requests.token")
    ) {
      throw new HttpFailure(409, "token_taken");
    }
    throw error;
  }
  const request = await getRequest(userId, id, context.env.DB);
  return context.json({ request: publicRequest(request!) }, 201);
});

app.get("/v1/requests/:id", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, false);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const request = await getRequest(userId, context.req.param("id"), context.env.DB);
  if (request === null) return context.json({ error: "not_found" }, 404);
  return context.json({ request: publicRequest(request) });
});

app.post("/v1/requests/:id/events", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const body = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    typeof body.event !== "string" ||
    !publicEvents.has(body.event) ||
    !integer(body.at)
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const event = body.event;
  const at = body.at;
  const keys = cEvents.has(event) ? ["event", "at", "c"] : ["event", "at"];
  const optionalKeys = [
    ...(event === "grievance_sent" || event === "board_ready" ? ["penaltyAcknowledged"] : []),
    ...(event === "grievance_answered" ? ["unsatisfactory", "receivedAt"] : []),
    ...(event === "reply" ? ["receivedAt"] : [])
  ];
  if (
    !keys.every((key) => Object.hasOwn(body, key)) ||
    Object.keys(body).some((key) => !keys.includes(key) && !optionalKeys.includes(key))
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  if (
    body.receivedAt !== undefined &&
    (!["reply", "grievance_answered"].includes(event) ||
      !integer(body.receivedAt) ||
      body.receivedAt > at)
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const receivedAt = body.receivedAt as number | undefined;
  const commitment = body.c;
  if (
    (cEvents.has(event) &&
      (typeof commitment !== "string" || !/^[a-f0-9]{64}$/u.test(commitment))) ||
    (!cEvents.has(event) && commitment !== undefined) ||
    (body.penaltyAcknowledged !== undefined && typeof body.penaltyAcknowledged !== "boolean") ||
    (body.unsatisfactory !== undefined && typeof body.unsatisfactory !== "boolean")
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const requestId = context.req.param("id");
  const request = await getRequest(userId, requestId, context.env.DB);
  if (request === null) return context.json({ error: "not_found" }, 404);
  const duplicate = await getStoredEvent(userId, requestId, event, at, context.env.DB);
  if (duplicate !== null) {
    if (
      duplicate.c !== (typeof commitment === "string" ? commitment : null) ||
      (duplicate.receivedAt ?? null) !== (receivedAt ?? null)
    ) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    if (request.state.status !== "draft") await rescheduleDeadline(context.env, userId, requestId);
    return context.json({
      state: request.state,
      receipt: duplicate.receipt,
      logIndex: duplicate.logIndex,
      ...(duplicate.receivedAt === undefined ? {} : { receivedAt: duplicate.receivedAt }),
      duplicate: true
    });
  }
  let nextState: RightsState;
  try {
    nextState = applyEvent(request.state, eventFromBody(event, at, body, request.state));
  } catch {
    throw new HttpFailure(409, "invalid_transition");
  }
  const reservedVersion = await reserveEvent(
    userId,
    requestId,
    request.version,
    request.state.status,
    event,
    Math.floor(Date.now() / 1000),
    context.env.DB
  );
  if (reservedVersion === null) throw new HttpFailure(409, "conflict");
  let receipt: unknown | null = null;
  let logIndex: number | null = null;
  try {
    if (cEvents.has(event)) {
      try {
        const [appended] = await context.env.PROOF.append(RIGHTS_ORIGIN, [
          rightsEntry(entryKind(event), at, commitment as string)
        ]);
        if (appended === undefined) throw new Error("Proof Core returned no receipt");
        receipt = appended;
        logIndex = appended.index;
      } catch {
        throw new HttpFailure(503, "log_unavailable");
      }
    }
    const committed = await commitEvent(
      userId,
      requestId,
      event,
      reservedVersion,
      at,
      typeof commitment === "string" ? commitment : null,
      logIndex,
      receipt,
      nextState,
      Math.floor(Date.now() / 1000),
      receivedAt ?? null,
      context.env.DB
    );
    if (!committed) throw new HttpFailure(409, "conflict");
  } catch (error) {
    await revertEvent(
      userId,
      requestId,
      event,
      reservedVersion,
      request.state.status,
      Math.floor(Date.now() / 1000),
      context.env.DB
    ).catch(() => undefined);
    throw error;
  }
  if (nextState.status !== "draft") await rescheduleDeadline(context.env, userId, requestId);
  return context.json(
    {
      state: nextState,
      receipt,
      logIndex,
      ...(receivedAt === undefined ? {} : { receivedAt })
    },
    201
  );
});

app.delete("/v1/requests/:id", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const requestId = context.req.param("id");
  const deleted = await deleteRequest(userId, requestId, context.env.DB);
  if (!deleted) return context.json({ error: "not_found" }, 404);
  await cancelDeadline(context.env, requestId);
  return context.json({ ok: true });
});

app.delete("/v1/me", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const requestIds = await deleteUserData(userId, context.env.DB);
  await Promise.all(requestIds.map((requestId) => cancelDeadline(context.env, requestId)));
  return context.json({
    ok: true,
    message:
      "Private records were deleted. Rights log hashes and published receipts remain in the transparency log."
  });
});

app.get("/v1/log/key", async (context) => {
  await limitPublicRequest(context.req.raw, context.env);
  try {
    return context.json({
      origin: RIGHTS_ORIGIN,
      verifierKey: await context.env.PROOF.verifierKey(RIGHTS_ORIGIN)
    });
  } catch {
    throw new HttpFailure(503, "log_unavailable");
  }
});

app.post("/v1/push/subscriptions", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  const body = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    !hasExactKeys(body, ["endpoint", "keys"]) ||
    typeof body.endpoint !== "string" ||
    body.endpoint.length > 2048 ||
    allowedPushEndpoint(body.endpoint) === null ||
    !isRecord(body.keys) ||
    !hasExactKeys(body.keys, ["p256dh", "auth"]) ||
    typeof body.keys.p256dh !== "string" ||
    body.keys.p256dh.length !== 87 ||
    !/^[A-Za-z0-9_-]+$/u.test(body.keys.p256dh) ||
    typeof body.keys.auth !== "string" ||
    body.keys.auth.length !== 22 ||
    !/^[A-Za-z0-9_-]+$/u.test(body.keys.auth)
  ) {
    throw new HttpFailure(400, "invalid_subscription");
  }
  await upsertSubscription(
    userId,
    { endpoint: body.endpoint, p256dh: body.keys.p256dh, auth: body.keys.auth },
    Math.floor(Date.now() / 1000),
    context.env.DB
  );
  return context.json({ ok: true }, 201);
});

app.delete("/v1/push/subscriptions", async (context) => {
  const userId = await authenticate(context.req.raw, context.env, true);
  if (userId === null) return context.json({ error: "unauthorized" }, 401);
  let endpoint: string | null = null;
  if (context.req.raw.body !== null) {
    const body = await readJson(context.req.raw);
    if (
      !isRecord(body) ||
      !hasExactKeys(body, ["endpoint"]) ||
      typeof body.endpoint !== "string" ||
      allowedPushEndpoint(body.endpoint) === null
    ) {
      throw new HttpFailure(400, "invalid_request");
    }
    endpoint = body.endpoint;
  }
  await deleteSubscription(userId, endpoint, context.env.DB);
  return context.json({ ok: true });
});

app.notFound((context) => context.json({ error: "not_found" }, 404));

export { app, rescheduleDeadline, cancelDeadline };
export { RateLimiter } from "./rate-limit.js";
export { DeadlineWorkflow } from "./deadline-workflow.js";
export default app;
