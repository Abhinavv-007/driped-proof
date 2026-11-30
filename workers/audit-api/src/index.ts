import { WorkerEntrypoint } from "cloudflare:workers";
import { encodeBase64, parseCheckpoint, verifyCheckpoint, verifyReceipt } from "@driped/proof";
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
  verifyFirebaseToken
} from "@driped/worker-kit";
import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import {
  createAlert,
  createApiKey as insertApiKey,
  createExport,
  countExportEvents,
  deleteCleanedExpiredExports,
  createLog,
  createTenant,
  exportEntryPage,
  maxExportEntryTimestamp,
  deleteOldRateLimits,
  deleteMember,
  dueErasures,
  findApiKey,
  getErasure,
  getEvent,
  getExport,
  getLog,
  getLogForMember,
  getMembershipRole,
  getTenant,
  hasDueErasureForLog,
  listAlerts,
  listApiKeys,
  listLogs,
  listMemberTenants,
  listMembers,
  listSourceSummaries,
  sourceGaps,
  logStats,
  revokeAlert,
  revokeApiKey,
  scheduleErasure,
  searchEvents,
  setMember,
  takeRateLimit,
  destroySubjectDek,
  heartbeatCandidates,
  claimHeartbeatGap,
  clearHeartbeatGap,
  markExportFailed,
  markExportExpired,
  oldExports,
  pendingExpiredExports,
  pruneAlertFires,
  markExportCleanupComplete
} from "./data.js";
import {
  createWebhookSecret,
  encryptAlertSecret,
  parseApiKey,
  randomId,
  subjectHash,
  webhookUrl
} from "./crypto.js";
import {
  buildConsoleApiKey,
  buildConsoleLog,
  buildConsoleTenant,
  isValidApiKeyScopes
} from "./provisioning.js";
import {
  decryptEventPayload,
  storeCommitEvents,
  storeHostedEvents,
  storePendingConsoleAction
} from "./events.js";
import { MAX_EXPORT_EVENTS } from "./export.js";
import {
  auditOrigin,
  consumeQueue,
  drainExpiredEvents,
  EXPIRED_EXPORT_CLEANUP_LIMIT,
  requeuePendingEvents,
  requeueStaleExports,
  SCHEDULED_D1_QUERY_BUDGET
} from "./queue.js";
import type { AlertRow, ApiKeyRow, Env, LogMode, LogRow, MemberRole } from "./types.js";
import { parseEventBody, parseLimit, parseTimestamp, type HostedEvent } from "./validation.js";
import { canListR2ForDeletion, r2Budget, requireR2Reads, requireR2Writes } from "./r2-budget.js";

const app = new Hono<{ Bindings: Env }>();
app.get("/.well-known/security.txt", (context) => securityTxtResponse(context.req.raw));
type AuditContext = Context<{ Bindings: Env }>;

function currentTime(env: Env): number {
  if (env.ENVIRONMENT === "test" && env.TEST_NOW !== undefined) {
    const timestamp = Number(env.TEST_NOW);
    if (Number.isSafeInteger(timestamp) && timestamp >= 0) return timestamp;
  }
  return Date.now();
}

function allowedOrigins(env: Env): Set<string> {
  return new Set(
    (env.ALLOWED_ORIGINS ?? "https://driped.in,https://www.driped.in")
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean)
  );
}

const EXPORT_TOO_LARGE_MESSAGE =
  "Narrow the requested time range or split it into smaller exports.";

function failedExportBody(errorCode: string | null) {
  return errorCode === "export_too_large"
    ? { state: "failed", error: errorCode, message: EXPORT_TOO_LARGE_MESSAGE }
    : { state: "failed" };
}

function appendErrorDetails(context: AuditContext, error: unknown) {
  if (error instanceof HttpFailure && error.retryAfter !== undefined) {
    context.header("retry-after", String(error.retryAfter));
  }
  if (error instanceof HttpFailure && error.code === "export_too_large") {
    return context.json({ error: error.code, guidance: EXPORT_TOO_LARGE_MESSAGE }, 413);
  }
  if (error instanceof HttpFailure) {
    const includeRetryAfter =
      error.retryAfter !== undefined &&
      error.code !== "storage_quota_reached" &&
      error.code !== "read_quota_reached";
    return context.json(
      {
        error: error.code,
        ...(includeRetryAfter ? { retryAfter: error.retryAfter } : {})
      },
      error.status as ContentfulStatusCode
    );
  }
  return context.json({ error: "internal_error" }, 500);
}

app.use("*", async (context, next) => {
  const policy = buildSecurityHeaders(context.req.raw, allowedOrigins(context.env));
  policy.headers.forEach((value, name) => context.header(name, value));
  if (!policy.allowedOrigin) return context.json({ error: "origin_not_allowed" }, 403);
  await next();
});

app.onError((error, context) => appendErrorDetails(context, error));
app.options("*", (context) => context.body(null, 204));

async function enforceRate(
  env: Env,
  kind: "key" | "console",
  subject: string,
  limit: number,
  now: number
): Promise<void> {
  const result = await takeRateLimit(kind, subject, now, env.DB);
  if (result.count > limit) throw new HttpFailure(429, "rate_limited", result.retryAfter);
}

async function apiKeyContext(
  request: Request,
  env: Env,
  requestedLog: string,
  scope: string
): Promise<{ key: ApiKeyRow; log: LogRow; keyHash: string }> {
  const authorization = request.headers.get("authorization");
  const token = authorization?.startsWith("Bearer ") === true ? authorization.slice(7) : null;
  if (token === null || token.length === 0 || token.length > 8192) {
    throw new HttpFailure(401, "unauthorized");
  }
  const parsed = parseApiKey(token);
  if (parsed === null) throw new HttpFailure(401, "unauthorized");
  const key = await findApiKey(parsed.hash, env.DB);
  if (key === null) throw new HttpFailure(401, "unauthorized");
  if (key.logId !== requestedLog) throw new HttpFailure(404, "not_found");
  const log = await getLog(key.tenantId, key.logId, env.DB);
  if (log === null) throw new HttpFailure(404, "not_found");
  if ((log.testMode ? "test" : "live") !== parsed.mode) throw new HttpFailure(401, "unauthorized");
  if (!key.scopes.includes(scope)) throw new HttpFailure(403, "insufficient_scope");
  return { key, log, keyHash: parsed.hash };
}

async function consoleUser(request: Request, env: Env): Promise<string> {
  const token = bearerToken(request);
  if (token === null) throw new HttpFailure(401, "unauthorized");
  const userId = await verifyFirebaseToken(token, env);
  if (userId === null) throw new HttpFailure(401, "unauthorized");
  await enforceRate(env, "console", userId, 120, currentTime(env));
  return userId;
}

async function tenantRole(
  tenantId: string,
  userId: string,
  allowed: readonly MemberRole[],
  env: Env
): Promise<MemberRole> {
  const tenant = await getTenant(tenantId, env.DB);
  if (tenant === null) throw new HttpFailure(404, "not_found");
  const role = await getMembershipRole(tenantId, userId, env.DB);
  if (role === null) throw new HttpFailure(404, "not_found");
  if (!allowed.includes(role)) throw new HttpFailure(403, "forbidden");
  return role;
}

async function consoleLog(
  logId: string,
  userId: string,
  allowed: readonly MemberRole[],
  env: Env
): Promise<{ log: LogRow; role: MemberRole }> {
  const log = await getLogForMember(logId, userId, env.DB);
  if (log === null) throw new HttpFailure(404, "not_found");
  const role = await tenantRole(log.tenantId, userId, allowed, env);
  return { log, role };
}

async function isConsoleLog(log: LogRow, env: Env): Promise<boolean> {
  const tenant = await getTenant(log.tenantId, env.DB);
  return tenant !== null && log.logId === `${tenant.slug}-console`;
}

async function recordConsoleAction(
  env: Env,
  tenantId: string,
  userId: string,
  action: string,
  resource: string,
  metadata: Record<string, unknown> = {},
  deferOnQuota = false
): Promise<void> {
  const tenant = await getTenant(tenantId, env.DB);
  if (tenant === null) throw new HttpFailure(404, "not_found");
  const log = await getLog(tenantId, `${tenant.slug}-console`, env.DB);
  if (log === null) throw new HttpFailure(503, "console_log_unavailable");
  const event: HostedEvent = {
    actor: userId,
    action: `console.${action}`,
    resource,
    ts: currentTime(env),
    meta: metadata
  };
  try {
    await storeHostedEvents(env, log, [event], currentTime(env));
  } catch (error) {
    if (
      !deferOnQuota ||
      !(error instanceof HttpFailure) ||
      !["storage_quota_reached", "ingest_unavailable"].includes(error.code)
    ) {
      throw error;
    }
    await storePendingConsoleAction(env, log, event, currentTime(env));
  }
}

async function logForApi(request: Request, env: Env, logId: string, scope: string) {
  const context = await apiKeyContext(request, env, logId, scope);
  await enforceRate(env, "key", context.keyHash, scope === "append" ? 600 : 300, currentTime(env));
  return context;
}

async function createExportForLog(
  env: Env,
  log: LogRow,
  from?: number,
  to?: number
): Promise<string> {
  await requireR2Writes(env);
  await requireR2Reads(env);
  const checkpoint = await env.PROOF.consistency(auditOrigin(log.logId), 0n);
  const createdBefore = currentTime(env);
  const parsedCheckpoint = parseCheckpoint(checkpoint.checkpoint);
  if (parsedCheckpoint.size > 2_000_000n) {
    throw new HttpFailure(413, "export_too_large");
  }
  const size = Number(parsedCheckpoint.size);
  const verifierKey = await env.PROOF.verifierKey(auditOrigin(log.logId));
  const verified = verifyCheckpoint(checkpoint.checkpoint, [verifierKey]);
  if (parsedCheckpoint.origin !== auditOrigin(log.logId) || verified.verifiedKeys.length === 0) {
    throw new HttpFailure(503, "export_unavailable");
  }
  const lastEntry =
    size === 0 ? [] : await exportEntryPage(log.tenantId, log.logId, size - 1, size, 1, env.DB);
  if (size > 0 && lastEntry[0]?.index !== size - 1) {
    throw new HttpFailure(503, "export_unavailable");
  }
  const checkpointTo = await maxExportEntryTimestamp(log.tenantId, log.logId, size, env.DB);
  const manifestTo =
    to ?? (checkpointTo === null ? (from ?? null) : Math.max(checkpointTo, from ?? checkpointTo));
  const count = await countExportEvents(log.tenantId, log.logId, from, to, size, env.DB);
  if (count > MAX_EXPORT_EVENTS) throw new HttpFailure(413, "export_too_large");
  const exportId = randomId();
  await createExport(
    exportId,
    log.tenantId,
    log.logId,
    from,
    to,
    JSON.stringify({
      phase: "events",
      lastIndex: -1,
      part: 0,
      count: 0,
      maxIndex: size - 1,
      createdBefore,
      checkpoint: checkpoint.checkpoint,
      proof: checkpoint.proof,
      verifierKey,
      size,
      root: encodeBase64(parsedCheckpoint.root),
      manifestTo
    }),
    createdBefore,
    env.DB
  );
  try {
    await env.AUDIT_EXPORT.send({ exportId });
  } catch {
    await markExportFailed(exportId, env.DB);
    throw new HttpFailure(503, "export_unavailable");
  }
  return exportId;
}

async function cleanupExpiredExport(
  env: Env,
  exported: NonNullable<Awaited<ReturnType<typeof getExport>>>
): Promise<void> {
  if (!(await canListR2ForDeletion(env))) return;
  const keys = new Set<string>();
  const prefix = `exports/${exported.tenantId}/${exported.logId}/${exported.exportId}/`;
  let cursor: string | undefined;
  do {
    const page = await env.EVENTS.list({
      prefix,
      limit: 1000,
      ...(cursor === undefined ? {} : { cursor })
    });
    for (const object of page.objects) keys.add(object.key);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor !== undefined);
  if (exported.objectKey !== null) keys.add(exported.objectKey);
  const allKeys = [...keys];
  for (let offset = 0; offset < allKeys.length; offset += 1000) {
    await env.EVENTS.delete(allKeys.slice(offset, offset + 1000));
  }
  await markExportCleanupComplete(exported.exportId, env.DB);
}

function searchParameters(url: URL) {
  const from = parseTimestamp(url.searchParams.get("from") ?? undefined);
  const to = parseTimestamp(url.searchParams.get("to") ?? undefined);
  if (from !== undefined && to !== undefined && from > to) {
    throw new HttpFailure(400, "invalid_query");
  }
  const cursor = url.searchParams.get("cursor") ?? undefined;
  const actor = url.searchParams.get("actor") ?? undefined;
  const action = url.searchParams.get("action") ?? undefined;
  const resource = url.searchParams.get("resource") ?? undefined;
  let parsedCursor: { eventTs: number; eventId: string } | undefined;
  if (cursor !== undefined) {
    const match = /^(0|[1-9][0-9]*):([0-9a-f-]{36})$/iu.exec(cursor);
    if (match === null || !integer(Number(match[1]))) throw new HttpFailure(400, "invalid_query");
    parsedCursor = { eventTs: Number(match[1]), eventId: match[2] ?? "" };
  }
  return {
    ...(actor === undefined ? {} : { actor }),
    ...(action === undefined ? {} : { action }),
    ...(resource === undefined ? {} : { resource }),
    ...(from === undefined ? {} : { from }),
    ...(to === undefined ? {} : { to }),
    ...(parsedCursor === undefined ? {} : { cursor: parsedCursor }),
    limit: parseLimit(url.searchParams.get("limit") ?? undefined, 100, 200)
  };
}

async function searchResult(
  env: Env,
  log: LogRow,
  filters: ReturnType<typeof searchParameters>
): Promise<{ events: Array<Record<string, unknown>>; nextCursor: string | null }> {
  if (log.mode !== "hosted") throw new HttpFailure(400, "hosted_only");
  const rows = await searchEvents(log.tenantId, log.logId, filters, env.DB);
  const hasMore = rows.length > filters.limit;
  const page = rows.slice(0, filters.limit);
  const events: Array<Record<string, unknown>> = [];
  const dekCache = new Map<string, Promise<Uint8Array | null>>();
  for (const row of page) {
    let payload: Awaited<ReturnType<typeof decryptEventPayload>>;
    try {
      payload = await decryptEventPayload(env, row, dekCache, currentTime(env));
    } catch {
      events.push({
        id: row.eventId,
        index: row.logIndex,
        ts: row.eventTs,
        c: row.commitment,
        unavailable: true
      });
      continue;
    }
    events.push(
      "erased" in payload
        ? { id: row.eventId, index: row.logIndex, ts: row.eventTs, c: row.commitment, erased: true }
        : {
            id: row.eventId,
            index: row.logIndex,
            ts: row.eventTs,
            c: row.commitment,
            event: payload.event
          }
    );
  }
  const last = page.at(-1);
  const nextCursor = hasMore && last !== undefined ? `${last.eventTs}:${last.eventId}` : null;
  return { events, nextCursor };
}

function validRetention(value: unknown): value is number {
  return integer(value, 365) && value <= 3650;
}

app.get("/healthz", (context) => context.json({ ok: true }));

app.post("/v1/console/tenants", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw);
  if (!isRecord(body) || !hasExactKeys(body, ["name"])) {
    throw new HttpFailure(400, "invalid_request");
  }
  const name = objectString(body, "name", 200);
  const tenant = buildConsoleTenant(name, userId, currentTime(context.env));
  await createTenant(
    tenant.tenantId,
    tenant.slug,
    tenant.name,
    tenant.ownerUserId,
    tenant.consoleLogId,
    tenant.createdAt,
    context.env.DB
  );
  await recordConsoleAction(
    context.env,
    tenant.tenantId,
    userId,
    "tenant.create",
    `tenant/${tenant.tenantId}`,
    {
      slug: tenant.slug
    }
  );
  return context.json(
    { tenantId: tenant.tenantId, slug: tenant.slug, consoleLogId: tenant.consoleLogId },
    201
  );
});

app.get("/v1/console/tenants", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const tenants = await listMemberTenants(userId, context.env.DB);
  for (const tenant of tenants) {
    await recordConsoleAction(context.env, tenant.tenantId, userId, "tenant.list", "tenants");
  }
  return context.json({ tenants });
});

app.get("/v1/console/tenants/:tenantId/logs", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const tenantId = context.req.param("tenantId");
  await tenantRole(tenantId, userId, ["owner", "admin", "auditor"], context.env);
  const logs = await listLogs(tenantId, context.env.DB);
  await recordConsoleAction(context.env, tenantId, userId, "log.list", `tenant/${tenantId}/logs`);
  return context.json({ logs });
});

app.post("/v1/console/tenants/:tenantId/logs", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const tenantId = context.req.param("tenantId");
  await tenantRole(tenantId, userId, ["owner", "admin"], context.env);
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    (!hasExactKeys(body, ["name", "mode"]) &&
      !hasExactKeys(body, ["name", "mode", "retentionDays"]) &&
      !hasExactKeys(body, ["name", "mode", "testMode"]) &&
      !hasExactKeys(body, ["name", "mode", "retentionDays", "testMode"])) ||
    typeof body.mode !== "string" ||
    !["hosted", "commit"].includes(body.mode) ||
    (body.testMode !== undefined && typeof body.testMode !== "boolean") ||
    (body.retentionDays !== undefined && !validRetention(body.retentionDays))
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const name = objectString(body, "name", 200);
  const tenant = await getTenant(tenantId, context.env.DB);
  if (tenant === null) throw new HttpFailure(404, "not_found");
  const log = buildConsoleLog(
    tenant,
    name,
    body.mode as LogMode,
    currentTime(context.env),
    (body.retentionDays as number | undefined) ?? 400,
    body.testMode === true
  );
  await createLog(
    log.tenantId,
    log.logId,
    log.name,
    log.mode,
    log.retentionDays,
    log.createdAt,
    context.env.DB,
    log.testMode
  );
  await recordConsoleAction(context.env, tenantId, userId, "log.create", `log/${log.logId}`, {
    mode: log.mode,
    retentionDays: log.retentionDays
  });
  return context.json({ log }, 201);
});

app.get("/v1/console/logs/:logId/keys", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin"],
    context.env
  );
  const keys = await listApiKeys(log.tenantId, log.logId, context.env.DB);
  await recordConsoleAction(context.env, log.tenantId, userId, "key.list", `log/${log.logId}/keys`);
  return context.json({ keys });
});

app.get("/v1/console/logs/:logId/stats", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin", "auditor"],
    context.env
  );
  const stats = await logStats(log.tenantId, log.logId, context.env.DB);
  await recordConsoleAction(context.env, log.tenantId, userId, "stats.read", `log/${log.logId}`);
  return context.json(stats);
});

app.post("/v1/console/logs/:logId/keys", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin"],
    context.env
  );
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    !hasExactKeys(body, ["label", "scopes"]) ||
    !Array.isArray(body.scopes) ||
    !isValidApiKeyScopes(body.scopes)
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const label = objectString(body, "label", 100);
  if (
    (await isConsoleLog(log, context.env)) &&
    (body.scopes as string[]).some((scope) => scope !== "read" && scope !== "export")
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const generated = buildConsoleApiKey(
    log,
    label,
    body.scopes,
    currentTime(context.env)
  );
  await insertApiKey(generated, context.env.DB);
  await recordConsoleAction(
    context.env,
    log.tenantId,
    userId,
    "key.create",
    `log/${log.logId}/keys`,
    {
      keyId: generated.keyId,
      scopes: body.scopes
    }
  );
  return context.json({ keyId: generated.keyId, key: generated.key, scopes: body.scopes }, 201);
});

app.delete("/v1/console/logs/:logId/keys/:keyId", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin"],
    context.env
  );
  const revoked = await revokeApiKey(
    log.tenantId,
    log.logId,
    context.req.param("keyId"),
    currentTime(context.env),
    context.env.DB
  );
  if (!revoked) throw new HttpFailure(404, "not_found");
  await recordConsoleAction(
    context.env,
    log.tenantId,
    userId,
    "key.revoke",
    `key/${context.req.param("keyId")}`,
    {},
    true
  );
  return context.body(null, 204);
});

app.get("/v1/console/tenants/:tenantId/members", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const tenantId = context.req.param("tenantId");
  await tenantRole(tenantId, userId, ["owner"], context.env);
  const members = await listMembers(tenantId, context.env.DB);
  await recordConsoleAction(
    context.env,
    tenantId,
    userId,
    "member.list",
    `tenant/${tenantId}/members`
  );
  return context.json({ members });
});

app.put("/v1/console/tenants/:tenantId/members/:memberId", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const tenantId = context.req.param("tenantId");
  await tenantRole(tenantId, userId, ["owner"], context.env);
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    !hasExactKeys(body, ["role"]) ||
    !["owner", "admin", "auditor"].includes(String(body.role))
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const memberId = context.req.param("memberId");
  await setMember(
    tenantId,
    memberId,
    body.role as MemberRole,
    currentTime(context.env),
    context.env.DB
  );
  await recordConsoleAction(context.env, tenantId, userId, "member.set", `member/${memberId}`, {
    role: body.role
  });
  return context.body(null, 204);
});

app.delete("/v1/console/tenants/:tenantId/members/:memberId", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const tenantId = context.req.param("tenantId");
  await tenantRole(tenantId, userId, ["owner"], context.env);
  const memberId = context.req.param("memberId");
  if (!(await deleteMember(tenantId, memberId, context.env.DB))) {
    throw new HttpFailure(409, "owner_membership_protected");
  }
  await recordConsoleAction(
    context.env,
    tenantId,
    userId,
    "member.delete",
    `member/${memberId}`,
    {},
    true
  );
  return context.body(null, 204);
});

app.get("/v1/console/logs/:logId/alerts", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin"],
    context.env
  );
  const rows = await listAlerts(log.tenantId, log.logId, context.env.DB);
  const alerts = rows.map(({ encryptedSecret: _secret, ...alert }) => alert);
  await recordConsoleAction(
    context.env,
    log.tenantId,
    userId,
    "alert.list",
    `log/${log.logId}/alerts`
  );
  return context.json({ alerts });
});

app.post("/v1/console/logs/:logId/alerts", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin"],
    context.env
  );
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw);
  if (
    !isRecord(body) ||
    !hasExactKeys(body, ["action", "perActor", "count", "windowSeconds", "webhookUrl"]) ||
    !validText(body.action, 128) ||
    typeof body.perActor !== "boolean" ||
    !integer(body.count, 1) ||
    !integer(body.windowSeconds, 60) ||
    body.windowSeconds > 86_400 ||
    typeof body.webhookUrl !== "string" ||
    webhookUrl(body.webhookUrl) === null
  ) {
    throw new HttpFailure(400, "invalid_alert");
  }
  const alertId = randomId();
  const secret = createWebhookSecret(context.env);
  const encryptedSecret = await encryptAlertSecret(context.env, log.tenantId, alertId, secret);
  const alert: AlertRow = {
    alertId,
    tenantId: log.tenantId,
    logId: log.logId,
    action: body.action,
    perActor: body.perActor,
    threshold: body.count,
    windowSeconds: body.windowSeconds,
    webhookUrl: body.webhookUrl,
    encryptedSecret,
    createdAt: currentTime(context.env)
  };
  await createAlert(alert, context.env.DB);
  await recordConsoleAction(context.env, log.tenantId, userId, "alert.create", `alert/${alertId}`, {
    action: alert.action,
    count: alert.threshold
  });
  let binary = "";
  for (const byte of secret) binary += String.fromCharCode(byte);
  return context.json({ alertId, secret: btoa(binary) }, 201);
});

app.delete("/v1/console/logs/:logId/alerts/:alertId", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin"],
    context.env
  );
  if (
    !(await revokeAlert(
      log.tenantId,
      log.logId,
      context.req.param("alertId"),
      currentTime(context.env),
      context.env.DB
    ))
  ) {
    throw new HttpFailure(404, "not_found");
  }
  await recordConsoleAction(
    context.env,
    log.tenantId,
    userId,
    "alert.revoke",
    `alert/${context.req.param("alertId")}`,
    {},
    true
  );
  return context.body(null, 204);
});

app.get("/v1/console/logs/:logId/events", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin", "auditor"],
    context.env
  );
  const result = await searchResult(context.env, log, searchParameters(new URL(context.req.url)));
  await recordConsoleAction(context.env, log.tenantId, userId, "events.search", `log/${log.logId}`);
  return context.json(result);
});

app.post("/v1/console/logs/:logId/exports", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin", "auditor"],
    context.env
  );
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw);
  if (!isRecord(body) || Object.keys(body).some((key) => !["from", "to"].includes(key))) {
    throw new HttpFailure(400, "invalid_request");
  }
  const from = body.from === undefined ? undefined : body.from;
  const to = body.to === undefined ? undefined : body.to;
  if (
    (from !== undefined && !integer(from)) ||
    (to !== undefined && !integer(to)) ||
    (from !== undefined && to !== undefined && from > to)
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const exportId = await createExportForLog(
    context.env,
    log,
    from as number | undefined,
    to as number | undefined
  );
  await recordConsoleAction(
    context.env,
    log.tenantId,
    userId,
    "export.create",
    `export/${exportId}`
  );
  return context.json({ exportId }, 202);
});

app.get("/v1/console/logs/:logId/exports/:exportId", async (context) => {
  const userId = await consoleUser(context.req.raw, context.env);
  const { log } = await consoleLog(
    context.req.param("logId"),
    userId,
    ["owner", "admin", "auditor"],
    context.env
  );
  const exported = await getExport(
    log.tenantId,
    log.logId,
    context.req.param("exportId"),
    context.env.DB
  );
  if (exported === null) throw new HttpFailure(404, "not_found");
  if (exported.state === "building") return context.json({ state: "building" }, 202);
  if (exported.state === "failed") return context.json(failedExportBody(exported.errorCode), 410);
  if (exported.state === "expired") return context.json({ state: "expired" }, 410);
  if (exported.objectKey === null) throw new HttpFailure(404, "not_found");
  if (
    await hasDueErasureForLog(
      log.tenantId,
      log.logId,
      currentTime(context.env),
      context.env.DB
    )
  ) {
    return context.json({ error: "erasure_pending" }, 409);
  }
  await requireR2Reads(context.env);
  const object = await context.env.EVENTS.get(exported.objectKey);
  if (object === null) throw new HttpFailure(404, "not_found");
  await recordConsoleAction(
    context.env,
    log.tenantId,
    userId,
    "export.download",
    `export/${exported.exportId}`
  );
  return new Response(object.body, {
    headers: {
      "content-type": "application/zip",
      "content-disposition": `attachment; filename="${exported.exportId}.zip"`
    }
  });
});

app.get("/v1/logs/:logId/key", async (context) => {
  const { log } = await logForApi(context.req.raw, context.env, context.req.param("logId"), "read");
  return context.json({
    origin: auditOrigin(log.logId),
    key: await context.env.PROOF.verifierKey(auditOrigin(log.logId))
  });
});

app.post("/v1/logs/:logId/events", async (context) => {
  const { log } = await logForApi(
    context.req.raw,
    context.env,
    context.req.param("logId"),
    "append"
  );
  if (await isConsoleLog(log, context.env)) throw new HttpFailure(403, "forbidden");
  await requireR2Writes(context.env);
  const body: unknown = await readJson(context.req.raw, 1_048_576);
  const events = parseEventBody(body, log.mode);
  const ids =
    log.mode === "hosted"
      ? await storeHostedEvents(context.env, log, events as HostedEvent[], currentTime(context.env))
      : await storeCommitEvents(context.env, log, events as never[], currentTime(context.env));
  return context.json({ ids }, 202);
});

app.get("/v1/logs/:logId/events/:eventId/receipt", async (context) => {
  const { log } = await logForApi(context.req.raw, context.env, context.req.param("logId"), "read");
  const row = await getEvent(log.tenantId, log.logId, context.req.param("eventId"), context.env.DB);
  if (row === null) throw new HttpFailure(404, "not_found");
  if (row.status !== "integrated" || row.logIndex === null) {
    return context.json({ pending: true }, 202);
  }
  const origin = auditOrigin(log.logId);
  const receipt = await context.env.PROOF.receipt(origin, row.logIndex);
  const verified = verifyReceipt(receipt, [await context.env.PROOF.verifierKey(origin)], {
    expectedOrigin: origin,
    expectedCommitment: row.commitment
  });
  if (!verified.ok) throw new HttpFailure(503, "proof_unavailable");
  return context.json(receipt);
});

app.get("/v1/logs/:logId/events", async (context) => {
  const { log } = await logForApi(context.req.raw, context.env, context.req.param("logId"), "read");
  const result = await searchResult(context.env, log, searchParameters(new URL(context.req.url)));
  return context.json(result);
});

app.get("/v1/logs/:logId/sources", async (context) => {
  const { log } = await logForApi(context.req.raw, context.env, context.req.param("logId"), "read");
  const cursor = context.req.query("cursor");
  if (cursor !== undefined && cursor.length > 256) throw new HttpFailure(400, "invalid_query");
  const rows = await listSourceSummaries(log.tenantId, log.logId, cursor, context.env.DB);
  const page = rows.slice(0, 100);
  const gaps = await sourceGaps(
    log.tenantId,
    log.logId,
    page.map((row) => row.source),
    context.env.DB
  );
  const gapsBySource = new Map<string, typeof gaps>();
  for (const gap of gaps) {
    const values = gapsBySource.get(gap.source) ?? [];
    values.push(gap);
    gapsBySource.set(gap.source, values);
  }
  const now = currentTime(context.env);
  const sources = page.map((row) => {
    const sourceGaps = gapsBySource.get(row.source) ?? [];
    const lastHeartbeat = row.lastHeartbeat;
    return {
      source: row.source,
      lastSeq: row.lastSeq,
      gaps: sourceGaps.filter((gap) => gap.ordinal <= 100).map((gap) => [gap.from, gap.to]),
      gapsTruncated: sourceGaps.some((gap) => gap.ordinal > 100),
      lastHeartbeat,
      silent: lastHeartbeat === null || now - lastHeartbeat > 900_000
    };
  });
  return context.json({
    sources,
    nextCursor: rows.length > 100 ? (page.at(-1)?.source ?? null) : null
  });
});

app.post("/v1/logs/:logId/exports", async (context) => {
  const { log } = await logForApi(
    context.req.raw,
    context.env,
    context.req.param("logId"),
    "export"
  );
  const body: unknown = await readJson(context.req.raw);
  if (!isRecord(body) || Object.keys(body).some((key) => !["from", "to"].includes(key))) {
    throw new HttpFailure(400, "invalid_request");
  }
  const from = body.from === undefined ? undefined : body.from;
  const to = body.to === undefined ? undefined : body.to;
  if (
    (from !== undefined && !integer(from)) ||
    (to !== undefined && !integer(to)) ||
    (from !== undefined && to !== undefined && from > to)
  ) {
    throw new HttpFailure(400, "invalid_request");
  }
  const exportId = await createExportForLog(
    context.env,
    log,
    from as number | undefined,
    to as number | undefined
  );
  return context.json({ exportId }, 202);
});

app.get("/v1/logs/:logId/exports/:exportId", async (context) => {
  const { log } = await logForApi(
    context.req.raw,
    context.env,
    context.req.param("logId"),
    "export"
  );
  const exported = await getExport(
    log.tenantId,
    log.logId,
    context.req.param("exportId"),
    context.env.DB
  );
  if (exported === null) throw new HttpFailure(404, "not_found");
  if (exported.state === "building") return context.json({ state: "building" }, 202);
  if (exported.state === "failed") return context.json(failedExportBody(exported.errorCode), 410);
  if (exported.state === "expired") return context.json({ state: "expired" }, 410);
  if (exported.objectKey === null) throw new HttpFailure(404, "not_found");
  if (
    await hasDueErasureForLog(
      log.tenantId,
      log.logId,
      currentTime(context.env),
      context.env.DB
    )
  ) {
    return context.json({ error: "erasure_pending" }, 409);
  }
  await requireR2Reads(context.env);
  const object = await context.env.EVENTS.get(exported.objectKey);
  if (object === null) throw new HttpFailure(404, "not_found");
  return new Response(object.body, {
    headers: {
      "content-type": "application/zip",
      "content-disposition": `attachment; filename="${exported.exportId}.zip"`
    }
  });
});

app.post("/v1/logs/:logId/subjects/:subject/erase", async (context) => {
  const { key, log } = await logForApi(
    context.req.raw,
    context.env,
    context.req.param("logId"),
    "admin"
  );
  if (!key.scopes.includes("admin")) throw new HttpFailure(403, "insufficient_scope");
  if (log.mode !== "hosted") throw new HttpFailure(400, "hosted_only");
  const body: unknown = await readJson(context.req.raw);
  if (!isRecord(body) || !hasExactKeys(body, ["reason"]) || !validText(body.reason, 256)) {
    throw new HttpFailure(400, "invalid_request");
  }
  const digest = await subjectHash(context.env, log.tenantId, context.req.param("subject"));
  const scheduledAt = await scheduleErasure(
    log.tenantId,
    log.logId,
    digest,
    currentTime(context.env),
    log.retentionDays,
    body.reason,
    context.env.DB
  );
  return context.json({ subjectHash: digest, scheduledAt, state: "scheduled" }, 202);
});

app.get("/v1/logs/:logId/subjects/:subject/erase", async (context) => {
  const { log } = await logForApi(
    context.req.raw,
    context.env,
    context.req.param("logId"),
    "admin"
  );
  const digest = await subjectHash(context.env, log.tenantId, context.req.param("subject"));
  const status = await getErasure(log.tenantId, log.logId, digest, context.env.DB);
  if (status === null) throw new HttpFailure(404, "not_found");
  return context.json({
    scheduledAt: status.scheduledAt,
    state: status.state,
    dekGeneration: status.dekGeneration
  });
});

app.notFound((context) => context.json({ error: "not_found" }, 404));

function validText(value: unknown, maximum: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= maximum;
}

export const SCHEDULED_DUE_ERASURE_QUERY_COST = 1;
export const SCHEDULED_ERASURE_QUERY_COST = 4;
const SCHEDULED_NON_HEARTBEAT_MAINTENANCE_QUERY_RESERVE = 11;
export const SCHEDULED_HEARTBEAT_SCAN_QUERY_COST = 12;
export const SCHEDULED_MAINTENANCE_QUERY_RESERVE =
  SCHEDULED_NON_HEARTBEAT_MAINTENANCE_QUERY_RESERVE + SCHEDULED_HEARTBEAT_SCAN_QUERY_COST;

async function runScheduled(
  env: Env,
  now = Date.now(),
  d1QueryBudget = SCHEDULED_D1_QUERY_BUDGET
): Promise<void> {
  class QueryBudgetExceeded extends Error {}

  let queryCount = 0;
  const consumeQueries = (count = 1) => {
    if (queryCount + count > d1QueryBudget) {
      throw new QueryBudgetExceeded(`Scheduled D1 query budget exceeded: ${queryCount + count}`);
    }
    queryCount += count;
  };
  const preparedStatements = new WeakMap<object, D1PreparedStatement>();
  const baseDb = env.DB;
  const countedStatement = (statement: D1PreparedStatement): D1PreparedStatement => {
    const wrapped = new Proxy(statement, {
      get(target, property) {
        const value = Reflect.get(target, property, target) as unknown;
        if (property === "bind" && typeof value === "function") {
          return (...args: unknown[]) =>
            countedStatement((value as (...values: unknown[]) => D1PreparedStatement).apply(target, args));
        }
        if (
          ["run", "all", "first", "raw"].includes(String(property)) &&
          typeof value === "function"
        ) {
          return (...args: unknown[]) => {
            consumeQueries();
            return (value as (...values: unknown[]) => unknown).apply(target, args);
          };
        }
        return typeof value === "function" ? value.bind(target) : value;
      }
    });
    preparedStatements.set(wrapped, statement);
    return wrapped;
  };
  const countedDb = {
    prepare: (query: string) => countedStatement(baseDb.prepare(query)),
    batch: (statements: D1PreparedStatement[]) => {
      consumeQueries(statements.length);
      return baseDb.batch(
        statements.map((statement) => preparedStatements.get(statement) ?? statement)
      );
    },
    exec: (query: string) => {
      consumeQueries(query.split(";").filter((statement) => statement.trim() !== "").length);
      return baseDb.exec(query);
    }
  } as unknown as D1Database;
  const scheduledEnv = new Proxy(env, {
    get(target, property) {
      return property === "DB" ? countedDb : Reflect.get(target, property, target);
    }
  });

  const erasureLimit = Math.max(
    0,
    Math.floor(
      (d1QueryBudget -
        SCHEDULED_MAINTENANCE_QUERY_RESERVE -
        SCHEDULED_DUE_ERASURE_QUERY_COST) /
        SCHEDULED_ERASURE_QUERY_COST
    )
  );
  const erasures = await dueErasures(now, erasureLimit, scheduledEnv.DB);
  for (const erasure of erasures) {
    try {
      await destroySubjectDek(erasure, now, scheduledEnv.DB);
    } catch (error) {
      if (error instanceof QueryBudgetExceeded) break;
      throw error;
    }
  }

  for (const exported of await oldExports(now - 7 * 86_400_000, 1, scheduledEnv.DB)) {
    await markExportExpired(exported.exportId, scheduledEnv.DB);
  }
  await requeuePendingEvents(scheduledEnv, now);
  for (const exported of await pendingExpiredExports(EXPIRED_EXPORT_CLEANUP_LIMIT, scheduledEnv.DB)) {
    await cleanupExpiredExport(scheduledEnv, exported);
  }
  await deleteCleanedExpiredExports(now - 7 * 86_400_000, 1, scheduledEnv.DB);
  await pruneAlertFires(now, scheduledEnv.DB);
  await deleteOldRateLimits(now, scheduledEnv.DB);

  const budget = await r2Budget(scheduledEnv);
  if (
    !budget.readsFrozen &&
    !budget.writesFrozen &&
    queryCount + SCHEDULED_HEARTBEAT_SCAN_QUERY_COST <= d1QueryBudget
  ) {
    const candidates = await heartbeatCandidates(
      scheduledEnv.DB,
      1,
      Math.floor(now / 300_000)
    );
    for (const candidate of candidates) {
      const baseline = candidate.lastHeartbeat ?? candidate.lastEvent;
      if (now - baseline <= 900_000) {
        await clearHeartbeatGap(candidate.tenantId, candidate.logId, candidate.source, scheduledEnv.DB);
        continue;
      }
      if (
        await claimHeartbeatGap(
          candidate.tenantId,
          candidate.logId,
          candidate.source,
          baseline,
          now,
          scheduledEnv.DB
        )
      ) {
        try {
          await recordConsoleAction(
            scheduledEnv,
            candidate.tenantId,
            "audit-system",
            "source.heartbeat_gap",
            `log/${candidate.logId}/source/${candidate.source}`,
            { lastHeartbeat: candidate.lastHeartbeat, baseline }
          );
        } catch (error) {
          await clearHeartbeatGap(candidate.tenantId, candidate.logId, candidate.source, scheduledEnv.DB);
          throw error;
        }
      }
    }
  }
  if (!budget.readsFrozen && !budget.writesFrozen && queryCount + 2 <= d1QueryBudget) {
    await requeueStaleExports(scheduledEnv, now, 1);
  }
  await drainExpiredEvents(
    scheduledEnv,
    now,
    d1QueryBudget - queryCount
  );
}

export class AuditEntrypoint extends WorkerEntrypoint<Env> {
  runScheduled(scheduledTime: number): Promise<void> {
    const testBudget =
      this.env.ENVIRONMENT === "test" && this.env.TEST_SCHEDULED_D1_QUERY_BUDGET !== undefined
        ? Number(this.env.TEST_SCHEDULED_D1_QUERY_BUDGET)
        : SCHEDULED_D1_QUERY_BUDGET;
    const d1QueryBudget =
      Number.isSafeInteger(testBudget) && testBudget >= 0
        ? testBudget
        : SCHEDULED_D1_QUERY_BUDGET;
    return runScheduled(this.env, scheduledTime, d1QueryBudget);
  }
}

export default {
  fetch: app.fetch,
  queue: consumeQueue
};

export { app };
