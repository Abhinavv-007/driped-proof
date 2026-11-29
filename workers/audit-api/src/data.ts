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
  status: AuditEventRow["status"];
  log_index: number | null;
  created_at: number;
  expires_at: number;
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
  last_fired_window: number | null;
  created_at: number;
}

interface ExportDbRow {
  export_id: string;
  tenant_id: string;
  log_id: string;
  status: ExportRow["status"];
  object_key: string;
  created_at: number;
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
    status: row.status,
    logIndex: row.log_index,
    createdAt: row.created_at,
    expiresAt: row.expires_at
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
    lastFiredWindow: row.last_fired_window,
    createdAt: row.created_at
  };
}

function toExport(row: ExportDbRow): ExportRow {
  return {
    exportId: row.export_id,
    tenantId: row.tenant_id,
    logId: row.log_id,
    status: row.status,
    objectKey: row.object_key,
    createdAt: row.created_at
  };
}

const EVENT_COLUMNS =
  "tenant_id, log_id, event_id, mode, commitment, event_ts, actor, action, resource, source, seq, subject_hash, status, log_index, created_at, expires_at";

export async function createTenant(
  tenantId: string,
  slug: string,
  name: string,
  ownerUserId: string,
  consoleLogId: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db.batch([
    db
      .prepare("INSERT INTO tenants (tenant_id, slug, name, created_at) VALUES (?, ?, ?, ?)")
      .bind(tenantId, slug, name, now),
    db
      .prepare(
        "INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)"
      )
      .bind(tenantId, ownerUserId, now),
    db
      .prepare(
        "INSERT INTO logs (log_id, tenant_id, name, mode, retention_days, test_mode, created_at) VALUES (?, ?, 'Console audit', 'hosted', 400, 0, ?)"
      )
      .bind(consoleLogId, tenantId, now)
  ]);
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
  await db
    .prepare(
      "INSERT INTO logs (log_id, tenant_id, name, mode, retention_days, test_mode, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(logId, tenantId, name, mode, retentionDays, testMode ? 1 : 0, now)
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
  await db
    .prepare(
      "INSERT INTO api_keys (key_id, key_hash, tenant_id, log_id, label, scopes_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(
      input.keyId,
      input.keyHash,
      input.tenantId,
      input.logId,
      input.label,
      JSON.stringify(input.scopes),
      input.now
    )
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
  const result = await db
    .prepare(
      `INSERT OR IGNORE INTO audit_events (${EVENT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
      input.status,
      input.logIndex,
      input.createdAt,
      input.expiresAt
    )
    .run();
  return (result.meta.changes ?? 0) === 1;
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
  const placeholders = eventIds.map(() => "?").join(",");
  const rows = await db
    .prepare(
      `SELECT ${EVENT_COLUMNS} FROM audit_events WHERE tenant_id = ? AND log_id = ? AND status IN ('pending', 'preparing') AND event_id IN (${placeholders}) ORDER BY created_at, event_id`
    )
    .bind(tenantId, logId, ...eventIds)
    .all<EventDbRow>();
  return (rows.results ?? []).map(toEvent);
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

export interface HeartbeatCandidate {
  tenantId: string;
  logId: string;
  source: string;
  lastHeartbeat: number | null;
  lastEvent: number;
}

export async function heartbeatCandidates(db: D1Database): Promise<HeartbeatCandidate[]> {
  const rows = await db
    .prepare(
      `SELECT tenant_id, log_id, source,
        MAX(CASE WHEN action = 'audit.heartbeat' THEN event_ts END) AS last_heartbeat,
        MAX(event_ts) AS last_event
      FROM audit_events
      WHERE status = 'integrated' AND source IS NOT NULL
      GROUP BY tenant_id, log_id, source`
    )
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

export async function countEventsForAlert(
  tenantId: string,
  logId: string,
  action: string,
  from: number,
  actor: string | undefined,
  db: D1Database
): Promise<number> {
  const row =
    actor === undefined
      ? await db
          .prepare(
            "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND action = ? AND event_ts >= ? AND status = 'integrated'"
          )
          .bind(tenantId, logId, action, from)
          .first<{ count: number }>()
      : await db
          .prepare(
            "SELECT COUNT(*) AS count FROM audit_events WHERE tenant_id = ? AND log_id = ? AND action = ? AND actor = ? AND event_ts >= ? AND status = 'integrated'"
          )
          .bind(tenantId, logId, action, actor, from)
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
      "SELECT alert_id, tenant_id, log_id, action, per_actor, threshold, window_seconds, webhook_url, encrypted_secret, last_fired_window, created_at FROM alerts WHERE tenant_id = ? AND log_id = ? AND revoked_at IS NULL ORDER BY created_at"
    )
    .bind(tenantId, logId)
    .all<AlertDbRow>();
  return (rows.results ?? []).map(toAlert);
}

export async function createAlert(alert: AlertRow, db: D1Database): Promise<void> {
  await db
    .prepare(
      "INSERT INTO alerts (alert_id, tenant_id, log_id, action, per_actor, threshold, window_seconds, webhook_url, encrypted_secret, last_fired_window, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
      alert.lastFiredWindow,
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

export async function claimAlertWindow(
  alertId: string,
  windowStart: number,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "INSERT OR IGNORE INTO alert_fires (alert_id, window_start, created_at) VALUES (?, ?, ?)"
    )
    .bind(alertId, windowStart, now)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function createExport(
  exportId: string,
  tenantId: string,
  logId: string,
  objectKey: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO audit_exports (export_id, tenant_id, log_id, status, object_key, created_at) VALUES (?, ?, ?, 'ready', ?, ?)"
    )
    .bind(exportId, tenantId, logId, objectKey, now)
    .run();
}

export async function getExport(
  tenantId: string,
  logId: string,
  exportId: string,
  db: D1Database
): Promise<ExportRow | null> {
  const row = await db
    .prepare(
      "SELECT export_id, tenant_id, log_id, status, object_key, created_at FROM audit_exports WHERE tenant_id = ? AND log_id = ? AND export_id = ?"
    )
    .bind(tenantId, logId, exportId)
    .first<ExportDbRow>();
  return row === null ? null : toExport(row);
}

export async function getWrappedDek(
  tenantId: string,
  logId: string,
  subjectKey: string,
  db: D1Database
): Promise<Uint8Array | null> {
  const row = await db
    .prepare(
      "SELECT wrapped_dek FROM wrapped_deks WHERE tenant_id = ? AND log_id = ? AND subject_key = ?"
    )
    .bind(tenantId, logId, subjectKey)
    .first<{ wrapped_dek: ArrayBuffer }>();
  return row === null ? null : new Uint8Array(row.wrapped_dek);
}

export async function createWrappedDek(
  tenantId: string,
  logId: string,
  subjectKey: string,
  wrappedDek: Uint8Array,
  now: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "INSERT OR IGNORE INTO wrapped_deks (tenant_id, log_id, subject_key, wrapped_dek, created_at) VALUES (?, ?, ?, ?, ?)"
    )
    .bind(tenantId, logId, subjectKey, wrappedDek, now)
    .run();
  return (result.meta.changes ?? 0) === 1;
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
      "INSERT INTO subject_erasures (tenant_id, log_id, subject_hash, scheduled_at, state, reason, created_at) VALUES (?, ?, ?, ?, 'scheduled', ?, ?) ON CONFLICT (tenant_id, log_id, subject_hash) DO UPDATE SET scheduled_at = MAX(subject_erasures.scheduled_at, excluded.scheduled_at), state = 'scheduled', reason = excluded.reason"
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
): Promise<{ scheduledAt: number; state: "scheduled" | "destroyed" } | null> {
  const row = await db
    .prepare(
      "SELECT scheduled_at, state FROM subject_erasures WHERE tenant_id = ? AND log_id = ? AND subject_hash = ?"
    )
    .bind(tenantId, logId, subjectHash)
    .first<{ scheduled_at: number; state: "scheduled" | "destroyed" }>();
  return row === null ? null : { scheduledAt: row.scheduled_at, state: row.state };
}

export async function dueErasures(
  now: number,
  limit: number,
  db: D1Database
): Promise<Array<{ tenantId: string; logId: string; subjectHash: string }>> {
  const rows = await db
    .prepare(
      "SELECT tenant_id, log_id, subject_hash FROM subject_erasures WHERE state = 'scheduled' AND scheduled_at <= ? ORDER BY scheduled_at LIMIT ?"
    )
    .bind(now, limit)
    .all<{ tenant_id: string; log_id: string; subject_hash: string }>();
  return (rows.results ?? []).map((row) => ({
    tenantId: row.tenant_id,
    logId: row.log_id,
    subjectHash: row.subject_hash
  }));
}

export async function destroySubjectDek(
  tenantId: string,
  logId: string,
  subjectHash: string,
  now: number,
  db: D1Database
): Promise<void> {
  await db.batch([
    db
      .prepare("DELETE FROM wrapped_deks WHERE tenant_id = ? AND log_id = ? AND subject_key = ?")
      .bind(tenantId, logId, subjectHash),
    db
      .prepare(
        "UPDATE subject_erasures SET state = 'destroyed' WHERE tenant_id = ? AND log_id = ? AND subject_hash = ? AND scheduled_at <= ?"
      )
      .bind(tenantId, logId, subjectHash, now)
  ]);
}

export async function expiredEvents(
  now: number,
  limit: number,
  db: D1Database
): Promise<Array<{ tenantId: string; logId: string; eventId: string }>> {
  const rows = await db
    .prepare(
      "SELECT tenant_id, log_id, event_id FROM audit_events WHERE expires_at <= ? AND (actor IS NOT NULL OR action IS NOT NULL OR resource IS NOT NULL OR source IS NOT NULL OR seq IS NOT NULL OR subject_hash IS NOT NULL) ORDER BY expires_at LIMIT ?"
    )
    .bind(now, limit)
    .all<{ tenant_id: string; log_id: string; event_id: string }>();
  return (rows.results ?? []).map((row) => ({
    tenantId: row.tenant_id,
    logId: row.log_id,
    eventId: row.event_id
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
      "UPDATE audit_events SET actor = NULL, action = NULL, resource = NULL, source = NULL, seq = NULL, subject_hash = NULL WHERE tenant_id = ? AND log_id = ? AND event_id = ?"
    )
    .bind(tenantId, logId, eventId)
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
