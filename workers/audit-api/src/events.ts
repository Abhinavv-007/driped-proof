import { commit, encodeHex, jcsBytes, verifyCommitment } from "@driped/proof";
import { HttpFailure } from "@driped/worker-kit";
import { deleteEvents, getEventsByIds, getWrappedDek, insertEvents } from "./data.js";
import {
  decryptPayload,
  encryptPayload,
  eventDek,
  existingEventDek,
  randomId,
  subjectHash
} from "./crypto.js";
import type { CommitEvent, HostedEvent } from "./validation.js";
import type { AuditEventRow, Env, LogRow, QueueMessage } from "./types.js";

export function payloadKey(tenantId: string, logId: string, eventId: string): string {
  return `t/${tenantId}/${logId}/${eventId}`;
}

type DekCache = Map<string, Promise<Uint8Array | null>>;

async function cachedExistingDek(
  env: Env,
  row: AuditEventRow,
  cache: DekCache
): Promise<Uint8Array | null> {
  const subjectKey = row.subjectHash ?? "default";
  let pending = cache.get(subjectKey);
  if (pending === undefined) {
    pending = (async () => {
      const wrapped = await getWrappedDek(row.tenantId, row.logId, subjectKey, env.DB);
      return wrapped === null
        ? null
        : existingEventDek(env, row.tenantId, row.logId, subjectKey, wrapped);
    })();
    cache.set(subjectKey, pending);
  }
  return pending;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

async function existingHostedEvent(
  env: Env,
  row: AuditEventRow,
  event: HostedEvent,
  dekCache: DekCache
): Promise<boolean> {
  const dek = await cachedExistingDek(env, row, dekCache);
  if (dek === null) return row.subjectHash !== null;
  const object = await env.EVENTS.get(payloadKey(row.tenantId, row.logId, row.eventId));
  if (object === null) return false;
  const plaintext = await decryptPayload(
    dek,
    row.logId,
    row.eventId,
    new Uint8Array(await object.arrayBuffer())
  );
  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)) as {
    event?: unknown;
    salt?: unknown;
  };
  return (
    parsed.salt !== undefined &&
    parsed.event !== undefined &&
    sameBytes(jcsBytes(parsed.event as Record<string, unknown>), jcsBytes(event))
  );
}

function queueMessage(row: AuditEventRow): QueueMessage {
  return { tenantId: row.tenantId, logId: row.logId, eventId: row.eventId };
}

function sameCommitEvent(row: AuditEventRow, event: CommitEvent): boolean {
  return (
    row.mode === "commit" &&
    row.commitment === event.c &&
    row.eventTs === event.t &&
    row.source === (event.source ?? null) &&
    row.seq === (event.seq ?? null)
  );
}

export async function storeHostedEvent(
  env: Env,
  log: LogRow,
  event: HostedEvent,
  now: number
): Promise<string> {
  const [eventId] = await storeHostedEvents(env, log, [event], now);
  if (eventId === undefined) throw new Error("Missing stored event ID");
  return eventId;
}

export async function storeHostedEvents(
  env: Env,
  log: LogRow,
  events: readonly HostedEvent[],
  now: number
): Promise<string[]> {
  const requested = events.map((event) => ({ eventId: event.id ?? randomId(), event }));
  const unique = new Map<string, HostedEvent>();
  for (const item of requested) {
    const previous = unique.get(item.eventId);
    if (previous !== undefined && !sameBytes(jcsBytes(previous), jcsBytes(item.event))) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    unique.set(item.eventId, item.event);
  }

  const eventIds = [...unique.keys()];
  const existingRows = await getEventsByIds(log.tenantId, log.logId, eventIds, env.DB);
  const existingById = new Map(existingRows.map((row) => [row.eventId, row]));
  const existingDekCache: DekCache = new Map();
  const newDekCache = new Map<string, Promise<Uint8Array>>();
  const newRows: AuditEventRow[] = [];
  const encryptedById = new Map<string, Uint8Array>();
  const pending = new Map<string, QueueMessage>();

  const getNewDek = (subjectKey: string): Promise<Uint8Array> => {
    let value = newDekCache.get(subjectKey);
    if (value === undefined) {
      value = eventDek(env, log.tenantId, log.logId, subjectKey, now);
      newDekCache.set(subjectKey, value);
    }
    return value;
  };

  for (const [eventId, event] of unique) {
    const existing = existingById.get(eventId);
    if (existing !== undefined) {
      if (
        existing.mode !== "hosted" ||
        !(await existingHostedEvent(env, existing, event, existingDekCache))
      ) {
        throw new HttpFailure(409, "idempotency_conflict");
      }
      if (existing.status !== "integrated") pending.set(eventId, queueMessage(existing));
      continue;
    }

    const salt = crypto.getRandomValues(new Uint8Array(32));
    const { c } = commit(event, salt);
    const subjectDigest =
      typeof event.subject === "string"
        ? await subjectHash(env, log.tenantId, event.subject)
        : null;
    const subjectKey = subjectDigest ?? "default";
    const dek = await getNewDek(subjectKey);
    const encrypted = await encryptPayload(
      dek,
      log.logId,
      eventId,
      jcsBytes({ event, salt: encodeHex(salt) })
    );
    newRows.push({
      tenantId: log.tenantId,
      logId: log.logId,
      eventId,
      mode: "hosted",
      commitment: c,
      eventTs: event.ts,
      actor: event.actor,
      action: event.action,
      resource: event.resource,
      source: event.source ?? null,
      seq: event.seq ?? null,
      subjectHash: subjectDigest,
      status: "pending",
      logIndex: null,
      createdAt: now,
      expiresAt: now + log.retentionDays * 86_400_000
    });
    encryptedById.set(eventId, encrypted);
  }

  const inserted = await insertEvents(newRows, env.DB);
  const insertedRows = newRows.filter((_row, index) => inserted[index] === true);
  try {
    const racedIds = newRows
      .filter((_row, index) => inserted[index] !== true)
      .map((row) => row.eventId);
    if (racedIds.length > 0) {
      const racedRows = await getEventsByIds(log.tenantId, log.logId, racedIds, env.DB);
      const racedById = new Map(racedRows.map((row) => [row.eventId, row]));
      for (const eventId of racedIds) {
        const row = racedById.get(eventId);
        const event = unique.get(eventId);
        if (
          row === undefined ||
          event === undefined ||
          row.mode !== "hosted" ||
          !(await existingHostedEvent(env, row, event, existingDekCache))
        ) {
          throw new HttpFailure(409, "idempotency_conflict");
        }
        if (row.status !== "integrated") pending.set(eventId, queueMessage(row));
      }
    }

    const writes = await Promise.allSettled(
      insertedRows.map(async (row) => {
        const encrypted = encryptedById.get(row.eventId);
        if (encrypted === undefined) throw new Error("Missing encrypted event payload");
        await env.EVENTS.put(payloadKey(row.tenantId, row.logId, row.eventId), encrypted);
      })
    );
    const failedWrite = writes.find((result) => result.status === "rejected");
    if (failedWrite?.status === "rejected") throw failedWrite.reason;
    for (const row of insertedRows) pending.set(row.eventId, queueMessage(row));
    if (pending.size > 0) {
      await env.INGEST.sendBatch([...pending.values()].map((body) => ({ body })));
    }
  } catch (error) {
    await Promise.all(
      insertedRows.map((row) =>
        env.EVENTS.delete(payloadKey(row.tenantId, row.logId, row.eventId)).catch(() => undefined)
      )
    );
    await deleteEvents(
      log.tenantId,
      log.logId,
      insertedRows.map((row) => row.eventId),
      env.DB
    ).catch(() => undefined);
    if (error instanceof HttpFailure && error.status === 409) throw error;
    throw new HttpFailure(503, "ingest_unavailable");
  }

  return requested.map((item) => item.eventId);
}

export async function storeCommitEvent(
  env: Env,
  log: LogRow,
  event: CommitEvent,
  now: number
): Promise<string> {
  const [eventId] = await storeCommitEvents(env, log, [event], now);
  if (eventId === undefined) throw new Error("Missing stored event ID");
  return eventId;
}

export async function storeCommitEvents(
  env: Env,
  log: LogRow,
  events: readonly CommitEvent[],
  now: number
): Promise<string[]> {
  const requested = events.map((event) => ({ eventId: event.id ?? randomId(), event }));
  const unique = new Map<string, CommitEvent>();
  for (const item of requested) {
    const previous = unique.get(item.eventId);
    if (previous !== undefined && !sameBytes(jcsBytes(previous), jcsBytes(item.event))) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    unique.set(item.eventId, item.event);
  }

  const eventIds = [...unique.keys()];
  const existingRows = await getEventsByIds(log.tenantId, log.logId, eventIds, env.DB);
  const existingById = new Map(existingRows.map((row) => [row.eventId, row]));
  const newRows: AuditEventRow[] = [];
  const pending = new Map<string, QueueMessage>();
  for (const [eventId, event] of unique) {
    const existing = existingById.get(eventId);
    if (existing !== undefined) {
      if (!sameCommitEvent(existing, event)) {
        throw new HttpFailure(409, "idempotency_conflict");
      }
      if (existing.status !== "integrated") pending.set(eventId, queueMessage(existing));
      continue;
    }
    newRows.push({
      tenantId: log.tenantId,
      logId: log.logId,
      eventId,
      mode: "commit",
      commitment: event.c,
      eventTs: event.t,
      actor: null,
      action: null,
      resource: null,
      source: event.source ?? null,
      seq: event.seq ?? null,
      subjectHash: null,
      status: "pending",
      logIndex: null,
      createdAt: now,
      expiresAt: now + log.retentionDays * 86_400_000
    });
  }
  const inserted = await insertEvents(newRows, env.DB);
  const insertedRows = newRows.filter((_row, index) => inserted[index] === true);
  try {
    const racedIds = newRows
      .filter((_row, index) => inserted[index] !== true)
      .map((row) => row.eventId);
    if (racedIds.length > 0) {
      const racedRows = await getEventsByIds(log.tenantId, log.logId, racedIds, env.DB);
      const racedById = new Map(racedRows.map((row) => [row.eventId, row]));
      for (const eventId of racedIds) {
        const row = racedById.get(eventId);
        const event = unique.get(eventId);
        if (row === undefined || event === undefined || !sameCommitEvent(row, event)) {
          throw new HttpFailure(409, "idempotency_conflict");
        }
        if (row.status !== "integrated") pending.set(eventId, queueMessage(row));
      }
    }
    for (const row of insertedRows) pending.set(row.eventId, queueMessage(row));
    if (pending.size > 0) {
      await env.INGEST.sendBatch([...pending.values()].map((body) => ({ body })));
    }
  } catch (error) {
    await deleteEvents(
      log.tenantId,
      log.logId,
      insertedRows.map((row) => row.eventId),
      env.DB
    ).catch(() => undefined);
    if (error instanceof HttpFailure && error.status === 409) throw error;
    throw new HttpFailure(503, "ingest_unavailable");
  }
  return requested.map((item) => item.eventId);
}

export async function decryptEventPayload(
  env: Env,
  row: AuditEventRow,
  cache: DekCache = new Map()
): Promise<{ event: Record<string, unknown>; salt: string } | null> {
  const dek = await cachedExistingDek(env, row, cache);
  if (dek === null) return null;
  const object = await env.EVENTS.get(payloadKey(row.tenantId, row.logId, row.eventId));
  if (object === null) return null;
  const plaintext = await decryptPayload(
    dek,
    row.logId,
    row.eventId,
    new Uint8Array(await object.arrayBuffer())
  );
  const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    typeof (parsed as { salt?: unknown }).salt !== "string" ||
    !/^[0-9a-f]{64}$/u.test((parsed as { salt: string }).salt) ||
    (parsed as { event?: unknown }).event === undefined
  ) {
    throw new Error("Stored event payload is malformed");
  }
  const result = parsed as { event: Record<string, unknown>; salt: string };
  if (
    !verifyCommitment(
      result.event,
      Uint8Array.from(result.salt.match(/../gu) ?? [], (part) => parseInt(part, 16)),
      row.commitment
    )
  ) {
    throw new Error("Stored event commitment does not verify");
  }
  return result;
}
