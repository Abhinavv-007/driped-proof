import type { RightsState } from "@driped/rights";
import type { DirectoryEntry, RequestRow } from "./types.js";

interface RequestDbRow {
  id: string;
  user_id: string;
  company_id: string;
  type: RequestRow["type"];
  token: string;
  state_json: string;
  created_at: number;
  updated_at: number;
  version: number;
}

export interface StoredEvent {
  id: string;
  event: string;
  at: number;
  receivedAt?: number;
  c: string | null;
  logIndex: number | null;
  receipt: unknown | null;
}

export interface StoredSubscription {
  endpoint: string;
  p256dh: string;
  auth: string;
}

function toRequest(
  row: RequestDbRow,
  events: StoredEvent[] = []
): RequestRow & { events: StoredEvent[] } {
  return {
    id: row.id,
    userId: row.user_id,
    companyId: row.company_id,
    type: row.type,
    token: row.token,
    state: JSON.parse(row.state_json) as RightsState,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    version: row.version,
    events
  };
}

const REQUEST_COLUMNS =
  "id, user_id, company_id, type, token, state_json, created_at, updated_at, version";

export async function createRequest(
  userId: string,
  input: {
    id: string;
    companyId: string;
    type: RequestRow["type"];
    token: string;
    state: RightsState;
    now: number;
  },
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO requests (id, user_id, company_id, type, token, status, state_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(
      input.id,
      userId,
      input.companyId,
      input.type,
      input.token,
      input.state.status,
      JSON.stringify(input.state),
      input.now,
      input.now
    )
    .run();
}

export async function getRequest(
  userId: string,
  requestId: string,
  db: D1Database
): Promise<(RequestRow & { events: StoredEvent[] }) | null> {
  const row = await db
    .prepare(`SELECT ${REQUEST_COLUMNS} FROM requests WHERE user_id = ? AND id = ?`)
    .bind(userId, requestId)
    .first<RequestDbRow>();
  if (row === null) return null;
  const events = await listRequestEvents(userId, requestId, db);
  return toRequest(row, events);
}

export async function listRequests(userId: string, db: D1Database): Promise<RequestRow[]> {
  const result = await db
    .prepare(`SELECT ${REQUEST_COLUMNS} FROM requests WHERE user_id = ? ORDER BY updated_at DESC`)
    .bind(userId)
    .all<RequestDbRow>();
  return (result.results ?? []).map((row) => toRequest(row));
}

export async function updateState(
  userId: string,
  requestId: string,
  state: RightsState,
  updatedAt: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE requests SET status = ?, state_json = ?, updated_at = ?, version = version + 1 WHERE user_id = ? AND id = ?"
    )
    .bind(state.status, JSON.stringify(state), updatedAt, userId, requestId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function getStoredEvent(
  userId: string,
  requestId: string,
  event: string,
  at: number,
  db: D1Database
): Promise<StoredEvent | null> {
  const row = await db
    .prepare(
      "SELECT id, event, at, received_at, c, log_index, receipt_json FROM request_events WHERE user_id = ? AND request_id = ? AND event = ? AND at = ?"
    )
    .bind(userId, requestId, event, at)
    .first<{
      id: string;
      event: string;
      at: number;
      received_at: number | null;
      c: string | null;
      log_index: number | null;
      receipt_json: string | null;
    }>();
  if (row === null) return null;
  return {
    id: row.id,
    event: row.event,
    at: row.at,
    ...(row.received_at === null ? {} : { receivedAt: row.received_at }),
    c: row.c,
    logIndex: row.log_index,
    receipt: row.receipt_json === null ? null : (JSON.parse(row.receipt_json) as unknown)
  };
}

export async function storeEvent(
  userId: string,
  requestId: string,
  event: string,
  at: number,
  c: string | null,
  logIndex: number | null,
  receipt: unknown | null,
  receivedAt: number | null,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT OR IGNORE INTO request_events (id, request_id, user_id, event, at, received_at, c, log_index, receipt_json, created_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM requests WHERE user_id = ? AND id = ?)"
    )
    .bind(
      crypto.randomUUID(),
      requestId,
      userId,
      event,
      at,
      receivedAt,
      c,
      logIndex,
      receipt === null ? null : JSON.stringify(receipt),
      Math.floor(Date.now() / 1000),
      userId,
      requestId
    )
    .run();
}

export async function commitEvent(
  userId: string,
  requestId: string,
  event: string,
  reservedVersion: number,
  at: number,
  c: string | null,
  logIndex: number | null,
  receipt: unknown | null,
  state: RightsState,
  updatedAt: number,
  receivedAt: number | null,
  db: D1Database
): Promise<boolean> {
  const results = await db.batch([
    db
      .prepare(
        "UPDATE requests SET status = ?, state_json = ?, updated_at = ?, version = version + 1 WHERE user_id = ? AND id = ? AND status = ? AND version = ?"
      )
      .bind(
        state.status,
        JSON.stringify(state),
        updatedAt,
        userId,
        requestId,
        `pending:${event}`,
        reservedVersion
      ),
    db
      .prepare(
        "INSERT OR IGNORE INTO request_events (id, request_id, user_id, event, at, received_at, c, log_index, receipt_json, created_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM requests WHERE user_id = ? AND id = ? AND status = ? AND version = ?)"
      )
      .bind(
        crypto.randomUUID(),
        requestId,
        userId,
        event,
        at,
        receivedAt,
        c,
        logIndex,
        receipt === null ? null : JSON.stringify(receipt),
        updatedAt,
        userId,
        requestId,
        state.status,
        reservedVersion + 1
      )
  ]);
  return (results[0]?.meta.changes ?? 0) === 1;
}

export async function reserveEvent(
  userId: string,
  requestId: string,
  expectedVersion: number,
  expectedStatus: RightsState["status"],
  event: string,
  reservedAt: number,
  db: D1Database
): Promise<number | null> {
  const result = await db
    .prepare(
      "UPDATE requests SET status = ?, updated_at = ?, version = version + 1 WHERE user_id = ? AND id = ? AND version = ? AND (status = ? OR (status LIKE 'pending:%' AND updated_at < ?)) AND json_extract(state_json, '$.status') = ?"
    )
    .bind(
      `pending:${event}`,
      reservedAt,
      userId,
      requestId,
      expectedVersion,
      expectedStatus,
      reservedAt - 120,
      expectedStatus
    )
    .run();
  return (result.meta.changes ?? 0) === 1 ? expectedVersion + 1 : null;
}

export async function revertEvent(
  userId: string,
  requestId: string,
  event: string,
  reservedVersion: number,
  previousStatus: RightsState["status"],
  updatedAt: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "UPDATE requests SET status = ?, version = version + 1, updated_at = ? WHERE user_id = ? AND id = ? AND status = ? AND version = ?"
    )
    .bind(previousStatus, updatedAt, userId, requestId, `pending:${event}`, reservedVersion)
    .run();
}

export async function commitDeadlineEvent(
  userId: string,
  requestId: string,
  event: string,
  at: number,
  expectedStatus: RightsState["status"],
  expectedVersion: number,
  state: RightsState,
  updatedAt: number,
  db: D1Database
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE requests SET status = ?, state_json = ?, updated_at = ?, version = version + 1 WHERE user_id = ? AND id = ? AND status = ? AND version = ?"
    )
    .bind(
      state.status,
      JSON.stringify(state),
      updatedAt,
      userId,
      requestId,
      expectedStatus,
      expectedVersion
    )
    .run();
  if ((result.meta.changes ?? 0) !== 1) return false;
  await storeEvent(userId, requestId, event, at, null, null, null, null, db);
  return true;
}

export async function listRequestEvents(
  userId: string,
  requestId: string,
  db: D1Database
): Promise<StoredEvent[]> {
  const result = await db
    .prepare(
      "SELECT id, event, at, received_at, c, log_index, receipt_json FROM request_events WHERE user_id = ? AND request_id = ? ORDER BY at, id"
    )
    .bind(userId, requestId)
    .all<{
      id: string;
      event: string;
      at: number;
      received_at: number | null;
      c: string | null;
      log_index: number | null;
      receipt_json: string | null;
    }>();
  return (result.results ?? []).map((row) => ({
    id: row.id,
    event: row.event,
    at: row.at,
    ...(row.received_at === null ? {} : { receivedAt: row.received_at }),
    c: row.c,
    logIndex: row.log_index,
    receipt: row.receipt_json === null ? null : (JSON.parse(row.receipt_json) as unknown)
  }));
}

export async function deleteRequest(
  userId: string,
  requestId: string,
  db: D1Database
): Promise<boolean> {
  await db
    .prepare("DELETE FROM request_events WHERE user_id = ? AND request_id = ?")
    .bind(userId, requestId)
    .run();
  const result = await db
    .prepare("DELETE FROM requests WHERE user_id = ? AND id = ?")
    .bind(userId, requestId)
    .run();
  return (result.meta.changes ?? 0) === 1;
}

export async function deleteUserData(userId: string, db: D1Database): Promise<string[]> {
  const requests = await db
    .prepare("SELECT id FROM requests WHERE user_id = ?")
    .bind(userId)
    .all<{ id: string }>();
  const ids = (requests.results ?? []).map((request) => request.id);
  await db.batch([
    db.prepare("DELETE FROM request_events WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM requests WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM push_subscriptions WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM directory_flags WHERE user_id = ?").bind(userId)
  ]);
  return ids;
}

interface DirectoryDbRow {
  id: string;
  company: string;
  domains_json: string;
  channel_type: DirectoryEntry["channel"]["type"];
  channel_value: string;
  identifier_kind: DirectoryEntry["identifier"]["kind"];
  identifier_hint: string;
  source_url: string;
  last_checked: string;
  status: DirectoryEntry["status"];
}

function toDirectory(row: DirectoryDbRow): DirectoryEntry {
  return {
    id: row.id,
    company: row.company,
    domains: JSON.parse(row.domains_json) as string[],
    channel: { type: row.channel_type, value: row.channel_value },
    identifier: { kind: row.identifier_kind, hint: row.identifier_hint },
    sourceUrl: row.source_url,
    lastChecked: row.last_checked,
    status: row.status
  };
}

export async function listDirectory(
  userId: null,
  includeUnverified: boolean,
  db: D1Database
): Promise<DirectoryEntry[]> {
  const statusClause = includeUnverified
    ? "status IN ('verified', 'unverified', 'needs_recheck')"
    : "status = 'verified'";
  const result = await db
    .prepare(`SELECT * FROM directory WHERE ${statusClause} ORDER BY company, id`)
    .all<DirectoryDbRow>();
  void userId;
  return (result.results ?? []).map(toDirectory);
}

export async function upsertDirectoryEntry(
  userId: null,
  entry: DirectoryEntry,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO directory
       (id, company, domains_json, channel_type, channel_value, identifier_kind,
        identifier_hint, source_url, last_checked, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
        company = excluded.company,
        domains_json = excluded.domains_json,
        channel_type = excluded.channel_type,
        channel_value = excluded.channel_value,
        identifier_kind = excluded.identifier_kind,
        identifier_hint = excluded.identifier_hint,
        source_url = excluded.source_url,
        last_checked = excluded.last_checked,
        status = excluded.status`
    )
    .bind(
      entry.id,
      entry.company,
      JSON.stringify(entry.domains),
      entry.channel.type,
      entry.channel.value,
      entry.identifier.kind,
      entry.identifier.hint,
      entry.sourceUrl,
      entry.lastChecked,
      entry.status
    )
    .run();
  void userId;
}

export async function addDirectoryFlag(
  userId: string,
  entryId: string,
  reason: string,
  note: string,
  now: number,
  db: D1Database
): Promise<{ accepted: boolean; retryAfter?: number; distinctUsers: number }> {
  const existing = await db
    .prepare("SELECT last_flag_at FROM directory_flags WHERE user_id = ? AND entry_id = ?")
    .bind(userId, entryId)
    .first<{ last_flag_at: number }>();
  if (existing !== null && existing.last_flag_at + 86400 > now) {
    const count = await countDirectoryFlags(null, entryId, db);
    return {
      accepted: false,
      retryAfter: existing.last_flag_at + 86400 - now,
      distinctUsers: count
    };
  }
  const result = await db
    .prepare(
      `INSERT INTO directory_flags (user_id, entry_id, reason, note, last_flag_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id, entry_id) DO UPDATE SET
        reason = excluded.reason, note = excluded.note, last_flag_at = excluded.last_flag_at
       WHERE directory_flags.last_flag_at <= ?`
    )
    .bind(userId, entryId, reason, note, now, now - 86400)
    .run();
  if ((result.meta.changes ?? 0) !== 1) {
    const current = await db
      .prepare("SELECT last_flag_at FROM directory_flags WHERE user_id = ? AND entry_id = ?")
      .bind(userId, entryId)
      .first<{ last_flag_at: number }>();
    const count = await countDirectoryFlags(null, entryId, db);
    return {
      accepted: false,
      retryAfter: Math.max(1, (current?.last_flag_at ?? now) + 86400 - now),
      distinctUsers: count
    };
  }
  const distinctUsers = await countDirectoryFlags(null, entryId, db);
  if (distinctUsers >= 3) {
    await db
      .prepare("UPDATE directory SET status = 'needs_recheck' WHERE id = ? AND status = 'verified'")
      .bind(entryId)
      .run();
  }
  return { accepted: true, distinctUsers };
}

export async function countDirectoryFlags(
  userId: null,
  entryId: string,
  db: D1Database
): Promise<number> {
  const result = await db
    .prepare("SELECT COUNT(DISTINCT user_id) AS count FROM directory_flags WHERE entry_id = ?")
    .bind(entryId)
    .first<{ count: number }>();
  void userId;
  return result?.count ?? 0;
}

export async function upsertSubscription(
  userId: string,
  subscription: StoredSubscription,
  now: number,
  db: D1Database
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth, created_at = excluded.created_at"
    )
    .bind(userId, subscription.endpoint, subscription.p256dh, subscription.auth, now)
    .run();
}

export async function deleteSubscription(
  userId: string,
  endpoint: string | null,
  db: D1Database
): Promise<void> {
  if (endpoint === null) {
    await db.prepare("DELETE FROM push_subscriptions WHERE user_id = ?").bind(userId).run();
    return;
  }
  await db
    .prepare("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?")
    .bind(userId, endpoint)
    .run();
}

export async function listSubscriptions(
  userId: string,
  db: D1Database
): Promise<StoredSubscription[]> {
  const result = await db
    .prepare("SELECT endpoint, p256dh, auth FROM push_subscriptions WHERE user_id = ?")
    .bind(userId)
    .all<StoredSubscription>();
  return result.results ?? [];
}
