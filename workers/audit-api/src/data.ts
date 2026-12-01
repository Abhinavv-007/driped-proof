import type {
  AlertRow,
  ApiKeyRow,
  AuditEventRow,
  ExportRow,
  LogMode,
  LogRow,
  MemberRole,
  TenantRow
} from "./types.js";

interface TenantDbRow {
  tenant_id: string;
  slug: string;
  name: string;
  created_at: number;
}

interface LogDbRow {
  tenant_id: string;
  log_id: string;
  name: string;
  mode: LogMode;
  retention_days: number;
  test_mode: number;
  created_at: number;
}

interface EventDbRow {
  tenant_id: string;
  log_id: string;
  event_id: string;
  mode: LogMode;
  commitment: string;
  event_ts: number;
  actor: string | null;
  action: string | null;
  resource: string | null;
  source: string | null;
  seq: number | null;
  subject_hash: string | null;
  dek_generation: number;
  status: AuditEventRow["status"];
  log_index: number | null;
  created_at: number;
  expires_at: number;
  deferred_payload: ArrayBuffer | null;
}

interface AlertDbRow {
  alert_id: string;
  tenant_id: string;
  log_id: string;
  action: string;
  per_actor: number;
  threshold: number;
  window_seconds: number;
  webhook_url: string;
  encrypted_secret: ArrayBuffer;
  created_at: number;
}

interface ExportDbRow {
  export_id: string;
  tenant_id: string;
  log_id: string;
  state: ExportRow["state"];
  error_code: string | null;
  object_key: string | null;
  from_ts: number | null;
  to_ts: number | null;
  cursor: string | null;
  created_at: number;
}

function exportRangePredicate(eventTs: string, fromTs: string, toTs: string): string {
  return `(${fromTs} IS NULL OR ${eventTs} / 1000 >= ${fromTs} / 1000) AND (${toTs} IS NULL OR ${eventTs} / 1000 <= ${toTs} / 1000)`;
}

function toTenant(row: TenantDbRow): TenantRow {
  return {
    tenantId: row.tenant_id,
    slug: row.slug,
    name: row.name,
    createdAt: row.created_at
  };
}

function toLog(row: LogDbRow): LogRow {
  return {
    tenantId: row.tenant_id,
    logId: row.log_id,
    name: row.name,
    mode: row.mode,
    retentionDays: row.retention_days,
    testMode: row.test_mode === 1,
    createdAt: row.created_at
  };
}

function toEvent(row: EventDbRow): AuditEventRow {
  return {
    tenantId: row.tenant_id,
    logId: row.log_id,
    eventId: row.event_id,
    mode: row.mode,
    commitment: row.commitment,
    eventTs: row.event_ts,
    actor: row.actor,
    action: row.action,
    resource: row.resource,
    source: row.source,
    seq: row.seq,
    subjectHash: row.subject_hash,
    dekGeneration: row.dek_generation,
    status: row.status,
    logIndex: row.log_index,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    deferredPayload: row.deferred_payload === null ? null : new Uint8Array(row.deferred_payload)
  };
}

function toAlert(row: AlertDbRow): AlertRow {
  return {
    alertId: row.alert_id,
    tenantId: row.tenant_id,
    logId: row.log_id,
    action: row.action,
    perActor: row.per_actor === 1,
    threshold: row.threshold,
    windowSeconds: row.window_seconds,
    webhookUrl: row.webhook_url,
    encryptedSecret: new Uint8Array(row.encrypted_secret),
    createdAt: row.created_at
  };
}

function toExport(row: ExportDbRow): ExportRow {
  return {
    exportId: row.export_id,
    tenantId: row.tenant_id,
    logId: row.log_id,
    state: row.state,
    errorCode: row.error_code,
    objectKey: row.object_key,
    from: row.from_ts,
    to: row.to_ts,
    cursor: row.cursor,
    createdAt: row.created_at
  };
}

const EVENT_COLUMNS =
  "tenant_id, log_id, event_id, mode, commitment, event_ts, actor, action, resource, source, seq, subject_hash, dek_generation, status, log_index, created_at, expires_at, deferred_payload";

export interface SqlInsert {
  sql: string;
  values: Array<string | number>;
}

export function tenantInsertStatements(
  tenantId: string,
  slug: string,
  name: string,
  ownerUserId: string,
  consoleLogId: string,
  now: number
): SqlInsert[] {
  return [
    {
      sql: "INSERT INTO tenants (tenant_id, slug, name, created_at) VALUES (?, ?, ?, ?)",
      values: [tenantId, slug, name, now]
    },
    {
      sql: "INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)",
      values: [tenantId, ownerUserId, now]
    },
    {
      sql: "INSERT INTO logs (log_id, tenant_id, name, mode, retention_days, test_mode, created_at) VALUES (?, ?, 'Console audit', 'hosted', 400, 0, ?)",
      values: [consoleLogId, tenantId, now]
    }
  ];
}

export function logInsertStatement(
  tenantId: string,
  logId: string,
  name: string,
  mode: LogMode,
  retentionDays: number,
  now: number,
  testMode = false
): SqlInsert {
  return {
    sql: "INSERT INTO logs (log_id, tenant_id, name, mode, retention_days, test_mode, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    values: [logId, tenantId, name, mode, retentionDays, testMode ? 1 : 0, now]
  };
}

export function apiKeyInsertStatement(input: {
  keyId: string;
  keyHash: string;
  tenantId: string;
  logId: string;
  label: string;
  scopes: readonly string[];
  now: number;
}): SqlInsert {
  return {
    sql: "INSERT INTO api_keys (key_id, key_hash, tenant_id, log_id, label, scopes_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    values: [
      input.keyId,
      input.keyHash,
      input.tenantId,
      input.logId,
      input.label,
      JSON.stringify(input.scopes),
      input.now
    ]
  };
}

export async function createTenant(
  tenantId: string,
  slug: string,
  name: string,
  ownerUserId: string,
  consoleLogId: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db.batch(
    tenantInsertStatements(tenantId, slug, name, ownerUserId, consoleLogId, now).map((statement) =>
      db.prepare(statement.sql).bind(...statement.values)
    )
  );
}

export async function getTenant(tenantId: string, db: D1Database): Promise<TenantRow | null> {
  const row = await db
    .prepare("SELECT tenant_id, slug, name, created_at FROM tenants WHERE tenant_id = ?")
    .bind(tenantId)
    .first<TenantDbRow>();
  return row === null ? null : toTenant(row);
}

export async function listMemberTenants(
  userId: string,
  db: D1Database
): Promise<Array<TenantRow & { role: MemberRole }>> {
  const rows = await db
    .prepare(
      "SELECT t.tenant_id, t.slug, t.name, t.created_at, m.role FROM tenants t JOIN memberships m ON m.tenant_id = t.tenant_id WHERE m.user_id = ? ORDER BY t.name"
    )
    .bind(userId)
    .all<TenantDbRow & { role: MemberRole }>();
  return (rows.results ?? []).map((row) => ({ ...toTenant(row), role: row.role }));
}

export async function getMembershipRole(
  tenantId: string,
  userId: string,
  db: D1Database
): Promise<MemberRole | null> {
  const row = await db
    .prepare("SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?")
    .bind(tenantId, userId)
    .first<{ role: MemberRole }>();
  return row?.role ?? null;
}

export async function listMembers(
  tenantId: string,
  db: D1Database
): Promise<Array<{ userId: string; role: MemberRole; createdAt: number }>> {
  const rows = await db
    .prepare(
      "SELECT user_id, role, created_at FROM memberships WHERE tenant_id = ? ORDER BY created_at, user_id"
    )
    .bind(tenantId)
    .all<{ user_id: string; role: MemberRole; created_at: number }>();
  return (rows.results ?? []).map((row) => ({
    userId: row.user_id,
    role: row.role,
    createdAt: row.created_at
  }));
}

export async function setMember(
  tenantId: string,
  userId: string,
  role: MemberRole,
  now: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = excluded.role"
    )
    .bind(tenantId, userId, role, now)
    .run();
}

export async function deleteMember(
  tenantId: string,
  userId: string,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare("DELETE FROM memberships WHERE tenant_id = ? AND user_id = ? AND role <> 'owner'")
    .bind(tenantId, userId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function createLog(
  tenantId: string,
  logId: string,
  name: string,
  mode: LogMode,
  retentionDays: number,
  now: number,
  db: D1Database,
  testMode = false
): Promise<void> {
  const statement = logInsertStatement(tenantId, logId, name, mode, retentionDays, now, testMode);
  await db
    .prepare(statement.sql)
    .bind(...statement.values)
    .run();
}

export async function getLog(
  tenantId: string,
  logId: string,
  db: D1Database
): Promise<LogRow | null> {
  const row = await db
    .prepare(
      "SELECT tenant_id, log_id, name, mode, retention_days, test_mode, created_at FROM logs WHERE tenant_id = ? AND log_id = ?"
    )
    .bind(tenantId, logId)
    .first<LogDbRow>();
  return row === null ? null : toLog(row);
}

export async function getLogForMember(
  logId: string,
  userId: string,
  db: D1Database
): Promise<LogRow | null> {
  const row = await db
    .prepare(
      "SELECT l.tenant_id, l.log_id, l.name, l.mode, l.retention_days, l.test_mode, l.created_at FROM logs l JOIN memberships m ON m.tenant_id = l.tenant_id WHERE l.log_id = ? AND m.user_id = ?"
    )
    .bind(logId, userId)
    .first<LogDbRow>();
  return row === null ? null : toLog(row);
}

export async function listLogs(tenantId: string, db: D1Database): Promise<LogRow[]> {
  const rows = await db
    .prepare(
      "SELECT tenant_id, log_id, name, mode, retention_days, test_mode, created_at FROM logs WHERE tenant_id = ? ORDER BY created_at, log_id"
    )
    .bind(tenantId)
    .all<LogDbRow>();
  return (rows.results ?? []).map(toLog);
}

export async function createApiKey(
  input: {
    keyId: string;
    keyHash: string;
    tenantId: string;
    logId: string;
    label: string;
    scopes: readonly string[];
    now: number;
  },
  db: D1Database
): Promise<void> {
  const statement = apiKeyInsertStatement(input);
  await db
    .prepare(statement.sql)
    .bind(...statement.values)
    .run();
}

export async function findApiKey(keyHash: string, db: D1Database): Promise<ApiKeyRow | null> {
  const row = await db
    .prepare(
      "SELECT key_id, tenant_id, log_id, label, scopes_json, created_at, revoked_at FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL"
    )
    .bind(keyHash)
    .first<{
      key_id: string;
      tenant_id: string;
      log_id: string;
      label: string;
      scopes_json: string;
      created_at: number;
      revoked_at: number | null;
    }>();
  if (row === null) return null;
  return {
    keyId: row.key_id,
    tenantId: row.tenant_id,
    logId: row.log_id,
    label: row.label,
    scopes: JSON.parse(row.scopes_json) as string[],
    createdAt: row.created_at,
    revokedAt: row.revoked_at
  };
}

export async function listApiKeys(
  tenantId: string,
  logId: string,
  db: D1Database
): Promise<Array<Omit<ApiKeyRow, "scopes"> & { scopes: string[] }>> {
  const rows = await db
    .prepare(
      "SELECT key_id, tenant_id, log_id, label, scopes_json, created_at, revoked_at FROM api_keys WHERE tenant_id = ? AND log_id = ? ORDER BY created_at"
    )
    .bind(tenantId, logId)
    .all<{
      key_id: string;
      tenant_id: string;
      log_id: string;
      label: string;
      scopes_json: string;
      created_at: number;
      revoked_at: number | null;
    }>();
  return (rows.results ?? []).map((row) => ({
    keyId: row.key_id,
    tenantId: row.tenant_id,
    logId: row.log_id,
    label: row.label,
    scopes: JSON.parse(row.scopes_json) as string[],
    createdAt: row.created_at,
    revokedAt: row.revoked_at
  }));
}

export async function revokeApiKey(
  tenantId: string,
  logId: string,
  keyId: string,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE api_keys SET revoked_at = ? WHERE tenant_id = ? AND log_id = ? AND key_id = ? AND revoked_at IS NULL"
    )
    .bind(now, tenantId, logId, keyId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function insertEvent(input: AuditEventRow, db: D1Database): Promise<boolean> {
  return (await insertEvents([input], db))[0] ?? false;
}

export async function insertEvents(
  inputs: readonly AuditEventRow[],
  db: D1Database
): Promise<boolean[]> {
  if (inputs.length === 0) return [];
  const results = await db.batch(
    inputs.map((input) =>
      db
        .prepare(
          `INSERT OR IGNORE INTO audit_events (${EVENT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(
          input.tenantId,
          input.logId,
          input.eventId,
          input.mode,
          input.commitment,
          input.eventTs,
          input.actor,
          input.action,
          input.resource,
          input.source,
          input.seq,
          input.subjectHash,
          input.dekGeneration,
          input.status,
          input.logIndex,
          input.createdAt,
          input.expiresAt,
          input.deferredPayload ?? null
        )
    )
  );
  return results.map((result) => (result.meta.changes ?? 0) === 1);
}

export async function getEventsByIds(
  tenantId: string,
  logId: string,
  eventIds: readonly string[],
  db: D1Database
): Promise<AuditEventRow[]> {
  if (eventIds.length === 0) return [];
  const events: AuditEventRow[] = [];
  for (let offset = 0; offset < eventIds.length; offset += 88) {
    const batch = eventIds.slice(offset, offset + 88);
    const placeholders = batch.map(() => "?").join(",");
    const rows = await db
      .prepare(
        `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id IN (${placeholders})`
      )
      .bind(tenantId, logId, ...batch)
      .all<EventDbRow>();
    events.push(...(rows.results ?? []).map(toEvent));
  }
  return events;
}

export async function getCommitEventsByCommitments(
  tenantId: string,
  logId: string,
  commitments: readonly string[],
  db: D1Database
): Promise<AuditEventRow[]> {
  const rows: AuditEventRow[] = [];
  const unique = [...new Set(commitments)];
  for (let offset = 0; offset < unique.length; offset += 88) {
    const batch = unique.slice(offset, offset + 88);
    if (batch.length === 0) continue;
    const placeholders = batch.map(() => "?").join(",");
    const result = await db
      .prepare(
        `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE tenant_id = ? AND log_id = ? AND mode = 'commit' AND commitment IN (${placeholders})`
      )
      .bind(tenantId, logId, ...batch)
      .all<EventDbRow>();
    rows.push(...(result.results ?? []).map(toEvent));
  }
  return rows;
}

export async function deleteEvents(
  tenantId: string,
  logId: string,
  eventIds: readonly string[],
  db: D1Database
): Promise<void> {
  if (eventIds.length === 0) return;
  await db.batch(
    eventIds.map((eventId) =>
      db
        .prepare("DELETE FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ?")
        .bind(tenantId, logId, eventId)
    )
  );
}

export async function getEvent(
  tenantId: string,
  logId: string,
  eventId: string,
  db: D1Database
): Promise<AuditEventRow | null> {
  const row = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ?`
    )
    .bind(tenantId, logId, eventId)
    .first<EventDbRow>();
  return row === null ? null : toEvent(row);
}

export async function getEventByIndex(
  tenantId: string,
  logId: string,
  logIndex: number,
  db: D1Database
): Promise<AuditEventRow | null> {
  const row = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE tenant_id = ? AND log_id = ? AND log_index = ?`
    )
    .bind(tenantId, logId, logIndex)
    .first<EventDbRow>();
  return row === null ? null : toEvent(row);
}

export async function updateEventStatus(
  tenantId: string,
  logId: string,
  eventId: string,
  status: AuditEventRow["status"],
  logIndex: number | null,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE audit_events SET status = ?, log_index = ? WHERE tenant_id = ? AND log_id = ? AND event_id = ? AND status IN ('preparing', 'pending')"
    )
    .bind(status, logIndex, tenantId, logId, eventId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function updateIntegratedEvents(
  events: readonly Pick<AuditEventRow, "tenantId" | "logId" | "eventId" | "logIndex">[],
  db: D1Database
): Promise<void> {
  if (events.length === 0) return;
  await db.batch(
    events.map((event) =>
      db
        .prepare(
          "UPDATE audit_events SET status = 'integrated', log_index = ? WHERE tenant_id = ? AND log_id = ? AND event_id = ? AND status IN ('preparing', 'pending')"
        )
        .bind(event.logIndex, event.tenantId, event.logId, event.eventId)
    )
  );
}

export async function clearDeferredPayload(
  tenantId: string,
  logId: string,
  eventId: string,
  deferredPayload: Uint8Array,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE audit_events SET deferred_payload = NULL WHERE tenant_id = ? AND log_id = ? AND event_id = ? AND status IN ('pending', 'preparing') AND deferred_payload = ? AND expires_at > ? AND (subject_hash IS NULL OR NOT EXISTS (SELECT 1 FROM subject_erasures WHERE subject_erasures.tenant_id = audit_events.tenant_id AND subject_erasures.log_id = audit_events.log_id AND subject_erasures.subject_hash = audit_events.subject_hash AND subject_erasures.state = 'destroyed' AND subject_erasures.destroyed_generation > audit_events.dek_generation))"
    )
    .bind(tenantId, logId, eventId, deferredPayload, now)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function deferredPayloadIsActive(
  tenantId: string,
  logId: string,
  eventId: string,
  now: number,
  db: D1Database
): Promise<boolean> {
  const row = await db
    .prepare(
      "SELECT 1 AS active FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ? AND expires_at > ? AND (subject_hash IS NULL OR NOT EXISTS (SELECT 1 FROM subject_erasures WHERE subject_erasures.tenant_id = audit_events.tenant_id AND subject_erasures.log_id = audit_events.log_id AND subject_erasures.subject_hash = audit_events.subject_hash AND subject_erasures.state = 'destroyed' AND subject_erasures.destroyed_generation > audit_events.dek_generation))"
    )
    .bind(tenantId, logId, eventId, now)
    .first<{ active: number }>();
  return row !== null;
}

export async function setEventPending(
  tenantId: string,
  logId: string,
  eventId: string,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "UPDATE audit_events SET status = 'pending' WHERE tenant_id = ? AND log_id = ? AND event_id = ? AND status = 'preparing'"
    )
    .bind(tenantId, logId, eventId)
    .run();
}

export async function deleteEvent(
  tenantId: string,
  logId: string,
  eventId: string,
  db: D1Database
): Promise<void> {
  await db
    .prepare("DELETE FROM audit_events WHERE tenant_id = ? AND log_id = ? AND event_id = ?")
    .bind(tenantId, logId, eventId)
    .run();
}

export async function pendingEvents(
  tenantId: string,
  logId: string,
  eventIds: readonly string[],
  db: D1Database
): Promise<AuditEventRow[]> {
  if (eventIds.length === 0) return [];
  const events: AuditEventRow[] = [];
  const unique = [...new Set(eventIds)];
  for (let offset = 0; offset < unique.length; offset += 88) {
    const batch = unique.slice(offset, offset + 88);
    const placeholders = batch.map(() => "?").join(",");
    const rows = await db
      .prepare(
        `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status IN ('pending', 'preparing') AND event_id IN (${placeholders}) ORDER BY created_at, event_id`
      )
      .bind(tenantId, logId, ...batch)
      .all<EventDbRow>();
    events.push(...(rows.results ?? []).map(toEvent));
  }
  return events.sort(
    (left, right) => left.createdAt - right.createdAt || left.eventId.localeCompare(right.eventId)
  );
}

export async function listPendingEvents(
  now: number,
  limit: number,
  db: D1Database
): Promise<AuditEventRow[]> {
  const rows = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE (status = 'pending' OR (status = 'preparing' AND created_at <= ? - 120000)) ORDER BY created_at LIMIT ?`
    )
    .bind(now, limit)
    .all<EventDbRow>();
  return (rows.results ?? []).map(toEvent);
}

export interface EventFilters {
  actor?: string;
  action?: string;
  resource?: string;
  from?: number;
  to?: number;
  cursor?: { eventTs: number; eventId: string };
  limit: number;
}

export async function searchEvents(
  tenantId: string,
  logId: string,
  filters: EventFilters,
  db: D1Database
): Promise<AuditEventRow[]> {
  const clauses = ["tenant_id = ?", "log_id = ?", "status = 'integrated'"];
  const bindings: unknown[] = [tenantId, logId];
  if (filters.actor !== undefined) {
    clauses.push("actor = ?");
    bindings.push(filters.actor);
  }
  if (filters.action !== undefined) {
    clauses.push("action = ?");
    bindings.push(filters.action);
  }
  if (filters.resource !== undefined) {
    clauses.push("resource = ?");
    bindings.push(filters.resource);
  }
  if (filters.from !== undefined) {
    clauses.push("event_ts >= ?");
    bindings.push(filters.from);
  }
  if (filters.to !== undefined) {
    clauses.push("event_ts <= ?");
    bindings.push(filters.to);
  }
  if (filters.cursor !== undefined) {
    clauses.push("(event_ts > ? OR (event_ts = ? AND event_id > ?))");
    bindings.push(filters.cursor.eventTs, filters.cursor.eventTs, filters.cursor.eventId);
  }
  bindings.push(filters.limit + 1);
  const rows = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE ${clauses.join(" AND ")} ORDER BY event_ts, event_id LIMIT ?`
    )
    .bind(...bindings)
    .all<EventDbRow>();
  return (rows.results ?? []).map(toEvent);
}

export async function eventsForExport(
  tenantId: string,
  logId: string,
  from: number | undefined,
  to: number | undefined,
  limit: number,
  db: D1Database
): Promise<AuditEventRow[]> {
  const clauses = ["tenant_id = ?", "log_id = ?", "status = 'integrated'"];
  const bindings: unknown[] = [tenantId, logId];
  if (from !== undefined) {
    clauses.push("event_ts >= ?");
    bindings.push(from);
  }
  if (to !== undefined) {
    clauses.push("event_ts <= ?");
    bindings.push(to);
  }
  bindings.push(limit + 1);
  const rows = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE ${clauses.join(" AND ")} ORDER BY log_index LIMIT ?`
    )
    .bind(...bindings)
    .all<EventDbRow>();
  return (rows.results ?? []).map(toEvent);
}

export async function listSourceEvents(
  tenantId: string,
  logId: string,
  db: D1Database
): Promise<Array<Pick<AuditEventRow, "source" | "seq" | "action" | "eventTs">>> {
  const rows = await db
    .prepare(
      "SELECT source, seq, action, event_ts FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status = 'integrated' AND source IS NOT NULL ORDER BY source, seq"
    )
    .bind(tenantId, logId)
    .all<{ source: string; seq: number | null; action: string | null; event_ts: number }>();
  return (rows.results ?? []).map((row) => ({
    source: row.source,
    seq: row.seq,
    action: row.action,
    eventTs: row.event_ts
  }));
}

export interface SourceSummaryRow {
  source: string;
  lastSeq: number | null;
  lastHeartbeat: number | null;
}

export async function listSourceSummaries(
  tenantId: string,
  logId: string,
  cursor: string | undefined,
  db: D1Database
): Promise<SourceSummaryRow[]> {
  const rows = await db
    .prepare(
      `SELECT source, MAX(seq) AS last_seq,
         MAX(CASE WHEN action = 'audit.heartbeat' THEN event_ts END) AS last_heartbeat
       FROM audit_events
       WHERE tenant_id = ? AND log_id = ? AND status = 'integrated' AND source IS NOT NULL AND (? IS NULL OR source > ?)
       GROUP BY source ORDER BY source LIMIT 101`
    )
    .bind(tenantId, logId, cursor ?? null, cursor ?? null)
    .all<{ source: string; last_seq: number | null; last_heartbeat: number | null }>();
  return (rows.results ?? []).map((row) => ({
    source: row.source,
    lastSeq: row.last_seq,
    lastHeartbeat: row.last_heartbeat
  }));
}

export interface SourceGapRow {
  source: string;
  from: number;
  to: number;
  ordinal: number;
}

export async function sourceGaps(
  tenantId: string,
  logId: string,
  sources: readonly string[],
  db: D1Database
): Promise<SourceGapRow[]> {
  if (sources.length === 0) return [];
  const gaps: SourceGapRow[] = [];
  for (let offset = 0; offset < sources.length; offset += 88) {
    const batch = sources.slice(offset, offset + 88);
    const placeholders = batch.map(() => "?").join(",");
    const rows = await db
      .prepare(
        `WITH sequenced AS (
         SELECT source, seq, LAG(seq) OVER (PARTITION BY source ORDER BY seq) AS previous
         FROM audit_events
         WHERE tenant_id = ? AND log_id = ? AND status = 'integrated' AND seq IS NOT NULL AND source IN (${placeholders})
       ), gaps AS (
         SELECT source, previous + 1 AS gap_from, seq - 1 AS gap_to,
           ROW_NUMBER() OVER (PARTITION BY source ORDER BY seq) AS ordinal
         FROM sequenced WHERE previous IS NOT NULL AND seq > previous + 1
       )
       SELECT source, gap_from, gap_to, ordinal
       FROM gaps WHERE ordinal <= 101 ORDER BY source, ordinal`
      )
      .bind(tenantId, logId, ...batch)
      .all<{ source: string; gap_from: number; gap_to: number; ordinal: number }>();
    gaps.push(
      ...(rows.results ?? []).map((row) => ({
        source: row.source,
        from: row.gap_from,
        to: row.gap_to,
        ordinal: row.ordinal
      }))
    );
  }
  return gaps;
}

export interface HeartbeatCandidate {
  tenantId: string;
  logId: string;
  source: string;
  lastHeartbeat: number | null;
  lastEvent: number;
}

export async function heartbeatCandidates(
  db: D1Database,
  limit = 100,
  offset = 0
): Promise<HeartbeatCandidate[]> {
  const total = await db
    .prepare(
      `SELECT COUNT(*) AS total FROM (
        SELECT tenant_id, log_id, source
        FROM audit_events
        WHERE status = 'integrated' AND source IS NOT NULL
        GROUP BY tenant_id, log_id, source
      )`
    )
    .first<{ total: number }>();
  const totalCount = total?.total ?? 0;
  if (totalCount === 0) return [];
  const rowOffset = ((offset % totalCount) + totalCount) % totalCount;
  const rows = await db
    .prepare(
      `SELECT tenant_id, log_id, source,
        MAX(CASE WHEN action = 'audit.heartbeat' THEN event_ts END) AS last_heartbeat,
        MAX(event_ts) AS last_event
      FROM audit_events
      WHERE status = 'integrated' AND source IS NOT NULL
      GROUP BY tenant_id, log_id, source
      ORDER BY tenant_id, log_id, source
      LIMIT ? OFFSET ?`
    )
    .bind(limit, rowOffset)
    .all<{
      tenant_id: string;
      log_id: string;
      source: string;
      last_heartbeat: number | null;
      last_event: number;
    }>();
  return (rows.results ?? []).map((row) => ({
    tenantId: row.tenant_id,
    logId: row.log_id,
    source: row.source,
    lastHeartbeat: row.last_heartbeat,
    lastEvent: row.last_event
  }));
}

export async function claimHeartbeatGap(
  tenantId: string,
  logId: string,
  source: string,
  baselineTs: number,
  now: number,
  db: D1Database
): Promise<boolean> {
  await db
    .prepare(
      "DELETE FROM heartbeat_gaps WHERE tenant_id = ? AND log_id = ? AND source = ? AND baseline_ts <> ?"
    )
    .bind(tenantId, logId, source, baselineTs)
    .run();
  const result = await db
    .prepare(
      "INSERT OR IGNORE INTO heartbeat_gaps (tenant_id, log_id, source, baseline_ts, detected_at) VALUES (?, ?, ?, ?, ?)"
    )
    .bind(tenantId, logId, source, baselineTs, now)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function clearHeartbeatGap(
  tenantId: string,
  logId: string,
  source: string,
  db: D1Database
): Promise<void> {
  await db
    .prepare("DELETE FROM heartbeat_gaps WHERE tenant_id = ? AND log_id = ? AND source = ?")
    .bind(tenantId, logId, source)
    .run();
}

export async function alertEventTimestamps(
  tenantId: string,
  logId: string,
  action: string,
  eventTs: number,
  windowMs: number,
  actor: string | null | undefined,
  threshold: number,
  db: D1Database
): Promise<number[]> {
  const actorFilter =
    actor === undefined ? "" : actor === null ? " AND actor IS NULL" : " AND actor = ?";
  const actorValue = typeof actor === "string" ? [actor] : [];
  const limit = Math.max(1, threshold);
  const rows = await db
    .prepare(
      `WITH previous AS (
         SELECT event_ts FROM audit_events
         WHERE tenant_id = ? AND log_id = ? AND action = ?${actorFilter}
           AND event_ts >= ? AND event_ts <= ? AND status = 'integrated'
         ORDER BY event_ts DESC LIMIT ?
       ), later AS (
         SELECT event_ts FROM audit_events
         WHERE tenant_id = ? AND log_id = ? AND action = ?${actorFilter}
           AND event_ts > ? AND event_ts <= ? AND status = 'integrated'
         ORDER BY event_ts ASC LIMIT ?
       )
       SELECT event_ts FROM previous UNION ALL SELECT event_ts FROM later`
    )
    .bind(
      tenantId,
      logId,
      action,
      ...actorValue,
      eventTs - windowMs,
      eventTs,
      limit,
      tenantId,
      logId,
      action,
      ...actorValue,
      eventTs,
      eventTs + windowMs,
      limit
    )
    .all<{ event_ts: number }>();
  return (rows.results ?? []).map((row) => row.event_ts);
}

export async function countAlertEventsInWindow(
  tenantId: string,
  logId: string,
  action: string,
  from: number,
  to: number,
  actor: string | null | undefined,
  db: D1Database
): Promise<number> {
  const actorFilter =
    actor === undefined ? "" : actor === null ? " AND actor IS NULL" : " AND actor = ?";
  const actorValue = typeof actor === "string" ? [actor] : [];
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS count FROM audit_events
       WHERE tenant_id = ? AND log_id = ? AND action = ?${actorFilter}
         AND event_ts >= ? AND event_ts <= ? AND status = 'integrated'`
    )
    .bind(tenantId, logId, action, ...actorValue, from, to)
    .first<{ count: number }>();
  return row?.count ?? 0;
}

export async function listAlerts(
  tenantId: string,
  logId: string,
  db: D1Database
): Promise<AlertRow[]> {
  const rows = await db
    .prepare(
      "SELECT alert_id, tenant_id, log_id, action, per_actor, threshold, window_seconds, webhook_url, encrypted_secret, created_at FROM alerts WHERE tenant_id = ? AND log_id = ? AND revoked_at IS NULL ORDER BY created_at, alert_id"
    )
    .bind(tenantId, logId)
    .all<AlertDbRow>();
  return (rows.results ?? []).map(toAlert);
}

export async function createAlert(alert: AlertRow, db: D1Database): Promise<void> {
  await db
    .prepare(
      "INSERT INTO alerts (alert_id, tenant_id, log_id, action, per_actor, threshold, window_seconds, webhook_url, encrypted_secret, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(
      alert.alertId,
      alert.tenantId,
      alert.logId,
      alert.action,
      alert.perActor ? 1 : 0,
      alert.threshold,
      alert.windowSeconds,
      alert.webhookUrl,
      alert.encryptedSecret,
      alert.createdAt
    )
    .run();
}

export async function revokeAlert(
  tenantId: string,
  logId: string,
  alertId: string,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE alerts SET revoked_at = ? WHERE tenant_id = ? AND log_id = ? AND alert_id = ? AND revoked_at IS NULL"
    )
    .bind(now, tenantId, logId, alertId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function claimAlertEventWindow(
  alertId: string,
  actorKey: string,
  windowFrom: number,
  windowTo: number,
  firedAtSeconds: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      `INSERT INTO alert_fires (alert_id, actor_key, window_from, window_to, fired_at)
       SELECT ?, ?, ?, ?, ?
       WHERE NOT EXISTS (
         SELECT 1 FROM alert_fires
         WHERE alert_id = ? AND actor_key = ? AND window_from <= ? AND window_to >= ?
       )`
    )
    .bind(
      alertId,
      actorKey,
      windowFrom,
      windowTo,
      firedAtSeconds,
      alertId,
      actorKey,
      windowTo,
      windowFrom
    )
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function overlappingAlertFireWindows(
  alertId: string,
  actorKey: string,
  from: number,
  to: number,
  db: D1Database
): Promise<Array<{ windowFrom: number; windowTo: number }>> {
  const rows = await db
    .prepare(
      "SELECT window_from, window_to FROM alert_fires WHERE alert_id = ? AND actor_key = ? AND window_from <= ? AND window_to >= ?"
    )
    .bind(alertId, actorKey, to, from)
    .all<{ window_from: number; window_to: number }>();
  return (rows.results ?? []).map((row) => ({
    windowFrom: row.window_from,
    windowTo: row.window_to
  }));
}

const MAX_AUDIT_RETENTION_DAYS = 3_650;

export async function pruneAlertFires(now: number, db: D1Database): Promise<void> {
  await db
    .prepare(
      `DELETE FROM alert_fires
       WHERE fired_at < ? - (
         SELECT MIN(logs.retention_days, ?) * 86400
         FROM alerts
         JOIN logs ON logs.tenant_id = alerts.tenant_id AND logs.log_id = alerts.log_id
         WHERE alerts.alert_id = alert_fires.alert_id
       )`
    )
    .bind(Math.floor(now / 1000), MAX_AUDIT_RETENTION_DAYS)
    .run();
}

export async function createExport(
  exportId: string,
  tenantId: string,
  logId: string,
  from: number | undefined,
  to: number | undefined,
  cursor: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO audit_exports (export_id, tenant_id, log_id, state, from_ts, to_ts, cursor, created_at, updated_at) VALUES (?, ?, ?, 'building', ?, ?, ?, ?, ?)"
    )
    .bind(exportId, tenantId, logId, from ?? null, to ?? null, cursor, now, now)
    .run();
}

export async function updateExportCursor(
  exportId: string,
  cursor: string,
  db: D1Database,
  now = Date.now()
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE audit_exports SET cursor = ?, updated_at = ? WHERE export_id = ? AND state = 'building'"
    )
    .bind(cursor, now, exportId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function touchBuildingExport(
  exportId: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare("UPDATE audit_exports SET updated_at = ? WHERE export_id = ? AND state = 'building'")
    .bind(now, exportId)
    .run();
}

export async function staleBuildingExports(
  cutoff: number,
  limit: number,
  db: D1Database
): Promise<Array<{ exportId: string }>> {
  const rows = await db
    .prepare(
      "SELECT export_id FROM audit_exports WHERE state = 'building' AND updated_at <= ? ORDER BY updated_at, created_at LIMIT ?"
    )
    .bind(cutoff, limit)
    .all<{ export_id: string }>();
  return (rows.results ?? []).map((row) => ({ exportId: row.export_id }));
}

export async function touchStaleBuildingExport(
  exportId: string,
  cutoff: number,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE audit_exports SET updated_at = ? WHERE export_id = ? AND state = 'building' AND updated_at <= ?"
    )
    .bind(now, exportId, cutoff)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function markExportReady(
  exportId: string,
  objectKey: string,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE audit_exports SET state = 'ready', object_key = ?, cursor = NULL, error_code = NULL WHERE export_id = ? AND state = 'building'"
    )
    .bind(objectKey, exportId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function markExportFailed(
  exportId: string,
  db: D1Database,
  errorCode: string | null = null
): Promise<void> {
  await db
    .prepare(
      "UPDATE audit_exports SET state = 'failed', cursor = NULL, error_code = ? WHERE export_id = ? AND state = 'building'"
    )
    .bind(errorCode, exportId)
    .run();
}

export async function countExportEvents(
  tenantId: string,
  logId: string,
  from: number | undefined,
  to: number | undefined,
  size: number,
  db: D1Database
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status = 'integrated' AND log_index >= 0 AND log_index < ? AND ${exportRangePredicate("event_ts", "?", "?")}`
    )
    .bind(tenantId, logId, size, from ?? null, from ?? null, to ?? null, to ?? null)
    .first<{ count: number }>();
  return row?.count ?? 0;
}

export async function maxExportEventIndex(
  tenantId: string,
  logId: string,
  from: number | undefined,
  to: number | undefined,
  createdBefore: number,
  db: D1Database
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT MAX(log_index) AS maximum FROM audit_events WHERE tenant_id = ? AND log_id = ? AND created_at <= ? AND status = 'integrated' AND ${exportRangePredicate("event_ts", "?", "?")}`
    )
    .bind(tenantId, logId, createdBefore, from ?? null, from ?? null, to ?? null, to ?? null)
    .first<{ maximum: number | null }>();
  return row?.maximum ?? -1;
}

export async function countUnintegratedExportEvents(
  tenantId: string,
  logId: string,
  from: number | null,
  to: number | null,
  createdBefore: number,
  db: D1Database
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status <> 'integrated' AND created_at <= ? AND ${exportRangePredicate("event_ts", "?", "?")}`
    )
    .bind(tenantId, logId, createdBefore, from, from, to, to)
    .first<{ count: number }>();
  return row?.count ?? 0;
}

export async function exportEventsAfter(
  tenantId: string,
  logId: string,
  from: number | null,
  to: number | null,
  afterIndex: number,
  size: number,
  limit: number,
  db: D1Database
): Promise<AuditEventRow[]> {
  const rows = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events
       WHERE tenant_id = ? AND log_id = ? AND status = 'integrated' AND log_index > ? AND log_index < ?
         AND ${exportRangePredicate("event_ts", "?", "?")}
       ORDER BY log_index LIMIT ?`
    )
    .bind(tenantId, logId, afterIndex, size, from, from, to, to, limit)
    .all<EventDbRow>();
  return (rows.results ?? []).map(toEvent);
}

export interface ExportEntryRow {
  index: number;
  t: number;
  c: string;
}

export async function exportEntryPage(
  tenantId: string,
  logId: string,
  start: number,
  size: number,
  limit: number,
  db: D1Database
): Promise<ExportEntryRow[]> {
  const rows = await db
    .prepare(
      "SELECT log_index, event_ts, commitment FROM audit_events WHERE tenant_id = ? AND log_id = ? AND log_index >= ? AND log_index < ? ORDER BY log_index LIMIT ?"
    )
    .bind(tenantId, logId, start, size, limit)
    .all<{ log_index: number; event_ts: number; commitment: string }>();
  return (rows.results ?? []).map((row) => ({
    index: row.log_index,
    t: Math.floor(row.event_ts / 1000),
    c: row.commitment
  }));
}

export async function maxExportEntryTimestamp(
  tenantId: string,
  logId: string,
  size: number,
  db: D1Database
): Promise<number | null> {
  const row = await db
    .prepare(
      "SELECT MAX(event_ts) AS maximum FROM audit_events WHERE tenant_id = ? AND log_id = ? AND log_index >= 0 AND log_index < ?"
    )
    .bind(tenantId, logId, size)
    .first<{ maximum: number | null }>();
  return row?.maximum ?? null;
}

export async function oldExports(
  cutoff: number,
  limit: number,
  db: D1Database
): Promise<ExportRow[]> {
  const rows = await db
    .prepare(
      "SELECT export_id, tenant_id, log_id, state, error_code, object_key, from_ts, to_ts, cursor, created_at FROM audit_exports WHERE created_at < ? AND state <> 'expired' ORDER BY created_at LIMIT ?"
    )
    .bind(cutoff, limit)
    .all<ExportDbRow>();
  return (rows.results ?? []).map(toExport);
}

export async function markExportExpired(exportId: string, db: D1Database): Promise<void> {
  await db
    .prepare(
      "UPDATE audit_exports SET state = 'expired', cursor = 'cleanup', error_code = NULL WHERE export_id = ? AND state <> 'expired'"
    )
    .bind(exportId)
    .run();
}

export async function deleteExport(exportId: string, db: D1Database): Promise<void> {
  await db.prepare("DELETE FROM audit_exports WHERE export_id = ?").bind(exportId).run();
}

export async function getExport(
  tenantId: string,
  logId: string,
  exportId: string,
  db: D1Database
): Promise<ExportRow | null> {
  const row = await db
    .prepare(
      "SELECT export_id, tenant_id, log_id, state, error_code, object_key, from_ts, to_ts, cursor, created_at FROM audit_exports WHERE tenant_id = ? AND log_id = ? AND export_id = ?"
    )
    .bind(tenantId, logId, exportId)
    .first<ExportDbRow>();
  return row === null ? null : toExport(row);
}

export async function getWrappedDek(
  tenantId: string,
  logId: string,
  subjectKey: string,
  generation: number,
  db: D1Database
): Promise<Uint8Array | null> {
  const row = await db
    .prepare(
      "SELECT wrapped_dek FROM wrapped_deks WHERE tenant_id = ? AND log_id = ? AND subject_key = ? AND dek_generation = ?"
    )
    .bind(tenantId, logId, subjectKey, generation)
    .first<{ wrapped_dek: ArrayBuffer }>();
  return row === null ? null : new Uint8Array(row.wrapped_dek);
}

export async function createWrappedDek(
  tenantId: string,
  logId: string,
  subjectKey: string,
  generation: number,
  wrappedDek: Uint8Array,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "INSERT OR IGNORE INTO wrapped_deks (tenant_id, log_id, subject_key, dek_generation, wrapped_dek, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    )
    .bind(tenantId, logId, subjectKey, generation, wrappedDek, now)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function currentDekGeneration(
  tenantId: string,
  logId: string,
  subjectKey: string,
  db: D1Database
): Promise<number> {
  if (subjectKey === "default") return 0;
  const row = await db
    .prepare(
      "SELECT dek_generation FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND subject_hash = ?"
    )
    .bind(tenantId, logId, subjectKey)
    .first<{ dek_generation: number }>();
  return row?.dek_generation ?? 0;
}

export async function scheduleErasure(
  tenantId: string,
  logId: string,
  subjectHash: string,
  now: number,
  retentionDays: number,
  reason: string,
  db: D1Database
): Promise<number> {
  const latest = await db
    .prepare(
      "SELECT MAX(event_ts) AS latest FROM audit_events WHERE tenant_id = ? AND log_id = ? AND subject_hash = ?"
    )
    .bind(tenantId, logId, subjectHash)
    .first<{ latest: number | null }>();
  const scheduledAt =
    latest?.latest === null || latest?.latest === undefined
      ? now
      : Math.max(now, latest.latest + retentionDays * 86_400_000);
  await db
    .prepare(
      "INSERT INTO subject_erasures (tenant_id, log_id, subject_hash, scheduled_at, dek_generation, state, reason, created_at) VALUES (?, ?, ?, ?, 1, 'scheduled', ?, ?) ON CONFLICT (tenant_id, log_id, subject_hash) DO UPDATE SET scheduled_at = MAX(subject_erasures.scheduled_at, excluded.scheduled_at), dek_generation = subject_erasures.dek_generation + 1, state = 'scheduled', reason = excluded.reason"
    )
    .bind(tenantId, logId, subjectHash, scheduledAt, reason, now)
    .run();
  return scheduledAt;
}

export async function getErasure(
  tenantId: string,
  logId: string,
  subjectHash: string,
  db: D1Database
): Promise<{
  scheduledAt: number;
  state: "scheduled" | "destroyed";
  dekGeneration: number;
  destroyedGeneration: number;
} | null> {
  const row = await db
    .prepare(
      "SELECT scheduled_at, state, dek_generation, destroyed_generation FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND subject_hash = ?"
    )
    .bind(tenantId, logId, subjectHash)
    .first<{
      scheduled_at: number;
      state: "scheduled" | "destroyed";
      dek_generation: number;
      destroyed_generation: number;
    }>();
  return row === null
    ? null
    : {
        scheduledAt: row.scheduled_at,
        state: row.state,
        dekGeneration: row.dek_generation,
        destroyedGeneration: row.destroyed_generation
      };
}

export interface DueErasure {
  tenantId: string;
  logId: string;
  subjectHash: string;
  scheduledAt: number;
  dekGeneration: number;
}

export async function dueErasures(
  now: number,
  limit: number,
  db: D1Database
): Promise<DueErasure[]> {
  const rows = await db
    .prepare(
      "SELECT tenant_id, log_id, subject_hash, scheduled_at, dek_generation FROM subject_erasures WHERE state = 'scheduled' AND scheduled_at <= ? ORDER BY scheduled_at LIMIT ?"
    )
    .bind(now, limit)
    .all<{
      tenant_id: string;
      log_id: string;
      subject_hash: string;
      scheduled_at: number;
      dek_generation: number;
    }>();
  return (rows.results ?? []).map((row) => ({
    tenantId: row.tenant_id,
    logId: row.log_id,
    subjectHash: row.subject_hash,
    scheduledAt: row.scheduled_at,
    dekGeneration: row.dek_generation
  }));
}

export async function hasDueErasureForLog(
  tenantId: string,
  logId: string,
  now: number,
  db: D1Database
): Promise<boolean> {
  const row = await db
    .prepare(
      "SELECT 1 AS pending FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND state = 'scheduled' AND scheduled_at <= ? LIMIT 1"
    )
    .bind(tenantId, logId, now)
    .first<{ pending: number }>();
  return row !== null;
}

export async function destroySubjectDek(
  erasure: DueErasure,
  now: number,
  db: D1Database
): Promise<void> {
  await db.batch([
    db
      .prepare(
        "DELETE FROM wrapped_deks WHERE tenant_id = ? AND log_id = ? AND subject_key = ? AND dek_generation < ? AND EXISTS (SELECT 1 FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND subject_hash = ? AND dek_generation = ? AND scheduled_at = ? AND state = 'scheduled' AND scheduled_at <= ?)"
      )
      .bind(
        erasure.tenantId,
        erasure.logId,
        erasure.subjectHash,
        erasure.dekGeneration,
        erasure.tenantId,
        erasure.logId,
        erasure.subjectHash,
        erasure.dekGeneration,
        erasure.scheduledAt,
        now
      ),
    db
      .prepare(
        "UPDATE audit_events SET actor = NULL, action = NULL, resource = NULL, deferred_payload = NULL WHERE tenant_id = ? AND log_id = ? AND subject_hash = ? AND dek_generation < ? AND EXISTS (SELECT 1 FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND subject_hash = ? AND dek_generation = ? AND scheduled_at = ? AND state = 'scheduled' AND scheduled_at <= ?)"
      )
      .bind(
        erasure.tenantId,
        erasure.logId,
        erasure.subjectHash,
        erasure.dekGeneration,
        erasure.tenantId,
        erasure.logId,
        erasure.subjectHash,
        erasure.dekGeneration,
        erasure.scheduledAt,
        now
      ),
    db
      .prepare(
        "UPDATE subject_erasures SET state = 'destroyed', destroyed_generation = MAX(destroyed_generation, ?) WHERE tenant_id = ? AND log_id = ? AND subject_hash = ? AND dek_generation = ? AND scheduled_at = ? AND state = 'scheduled' AND scheduled_at <= ?"
      )
      .bind(
        erasure.dekGeneration,
        erasure.tenantId,
        erasure.logId,
        erasure.subjectHash,
        erasure.dekGeneration,
        erasure.scheduledAt,
        now
      ),
    db
      .prepare(
        "UPDATE audit_exports SET state = 'expired', cursor = 'cleanup' WHERE tenant_id = ? AND log_id = ? AND created_at <= ? AND state != 'expired' AND EXISTS (SELECT 1 FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND subject_hash = ? AND dek_generation = ? AND scheduled_at = ? AND state = 'destroyed' AND destroyed_generation >= ?)"
      )
      .bind(
        erasure.tenantId,
        erasure.logId,
        now,
        erasure.tenantId,
        erasure.logId,
        erasure.subjectHash,
        erasure.dekGeneration,
        erasure.scheduledAt,
        erasure.dekGeneration
      )
  ]);
}

export async function pendingExpiredExports(limit: number, db: D1Database): Promise<ExportRow[]> {
  const rows = await db
    .prepare(
      "SELECT export_id, tenant_id, log_id, state, error_code, object_key, from_ts, to_ts, cursor, created_at FROM audit_exports WHERE state = 'expired' AND cursor = 'cleanup' ORDER BY created_at LIMIT ?"
    )
    .bind(limit)
    .all<ExportDbRow>();
  return (rows.results ?? []).map(toExport);
}

export async function markExportCleanupComplete(exportId: string, db: D1Database): Promise<void> {
  await db
    .prepare(
      "UPDATE audit_exports SET cursor = NULL WHERE export_id = ? AND state = 'expired' AND cursor = 'cleanup'"
    )
    .bind(exportId)
    .run();
}

export async function deleteCleanedExpiredExports(
  cutoff: number,
  limit: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "DELETE FROM audit_exports WHERE export_id IN (SELECT export_id FROM audit_exports WHERE state = 'expired' AND cursor IS NULL AND created_at < ? ORDER BY created_at LIMIT ?)"
    )
    .bind(cutoff, limit)
    .run();
}

export async function expiredEvents(
  now: number,
  limit: number,
  db: D1Database
): Promise<
  Array<{ tenantId: string; logId: string; eventId: string; mode: LogMode; eventTs: number }>
> {
  const rows = await db
    .prepare(
      "SELECT tenant_id, log_id, event_id, mode, event_ts FROM audit_events WHERE expires_at <= ? AND (actor IS NOT NULL OR action IS NOT NULL OR resource IS NOT NULL OR source IS NOT NULL OR seq IS NOT NULL OR subject_hash IS NOT NULL) ORDER BY expires_at LIMIT ?"
    )
    .bind(now, limit)
    .all<{
      tenant_id: string;
      log_id: string;
      event_id: string;
      mode: LogMode;
      event_ts: number;
    }>();
  return (rows.results ?? []).map((row) => ({
    tenantId: row.tenant_id,
    logId: row.log_id,
    eventId: row.event_id,
    mode: row.mode,
    eventTs: row.event_ts
  }));
}

export async function expireEventMetadata(
  tenantId: string,
  logId: string,
  eventId: string,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "UPDATE audit_events SET actor = NULL, action = NULL, resource = NULL, source = NULL, seq = NULL, subject_hash = NULL, deferred_payload = NULL WHERE tenant_id = ? AND log_id = ? AND event_id = ?"
    )
    .bind(tenantId, logId, eventId)
    .run();
}

export async function expireHostedExportsForEvent(
  tenantId: string,
  logId: string,
  eventTs: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      `UPDATE audit_exports SET state = 'expired', cursor = 'cleanup' WHERE tenant_id = ? AND log_id = ? AND state IN ('building', 'ready') AND ${exportRangePredicate("?", "from_ts", "to_ts")}`
    )
    .bind(tenantId, logId, eventTs, eventTs)
    .run();
}

export async function takeRateLimit(
  kind: string,
  subject: string,
  now: number,
  db: D1Database
): Promise<{ count: number; retryAfter: number }> {
  const windowStart = Math.floor(now / 60_000) * 60_000;
  await db
    .prepare(
      "INSERT INTO rate_limits (kind, subject, window_start, count) VALUES (?, ?, ?, 1) ON CONFLICT (kind, subject) DO UPDATE SET count = CASE WHEN rate_limits.window_start = excluded.window_start THEN rate_limits.count + 1 ELSE 1 END, window_start = excluded.window_start"
    )
    .bind(kind, subject, windowStart)
    .run();
  const row = await db
    .prepare("SELECT count FROM rate_limits WHERE kind = ? AND subject = ?")
    .bind(kind, subject)
    .first<{ count: number }>();
  return {
    count: row?.count ?? 1,
    retryAfter: Math.max(1, Math.ceil((windowStart + 60_000 - now) / 1000))
  };
}

export async function deleteOldRateLimits(now: number, db: D1Database): Promise<void> {
  await db
    .prepare("DELETE FROM rate_limits WHERE window_start < ?")
    .bind(Math.floor(now / 60_000) * 60_000)
    .run();
}

export async function recordDeadLetter(
  tenantId: string,
  logId: string,
  eventId: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO ingest_dead_letters (tenant_id, log_id, event_id, attempts, reported_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(tenant_id, log_id, event_id) DO UPDATE SET attempts = attempts + 1, reported_at = excluded.reported_at"
    )
    .bind(tenantId, logId, eventId, now)
    .run();
}

export async function logStats(
  tenantId: string,
  logId: string,
  db: D1Database
): Promise<{
  pending: number;
  integrated: number;
  deadLetters: number;
  lastDeadLetterAt: number | null;
}> {
  const counts = await db
    .prepare(
      "SELECT SUM(CASE WHEN status IN ('pending', 'preparing') THEN 1 ELSE 0 END) AS pending, SUM(CASE WHEN status = 'integrated' THEN 1 ELSE 0 END) AS integrated FROM audit_events WHERE tenant_id = ? AND log_id = ?"
    )
    .bind(tenantId, logId)
    .first<{ pending: number | null; integrated: number | null }>();
  const dead = await db
    .prepare(
      "SELECT COUNT(*) AS count, MAX(reported_at) AS last_reported FROM ingest_dead_letters WHERE tenant_id = ? AND log_id = ?"
    )
    .bind(tenantId, logId)
    .first<{ count: number; last_reported: number | null }>();
  return {
    pending: counts?.pending ?? 0,
    integrated: counts?.integrated ?? 0,
    deadLetters: dead?.count ?? 0,
    lastDeadLetterAt: dead?.last_reported ?? null
  };
}
