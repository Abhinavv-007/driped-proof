import { commit, encodeHex, jcsBytes, verifyCommitment } from "@driped/proof";
import { HttpFailure } from "@driped/worker-kit";
import {
  deleteEvents,
  getCommitEventsByCommitments,
  getEventsByIds,
  getWrappedDek,
  getErasure,
  insertEvents,
  currentDekGeneration
} from "./data.js";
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
import { requireR2Reads, requireR2Writes } from "./r2-budget.js";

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
  const cacheKey = `${subjectKey}\u0000${row.dekGeneration}`;
  let pending = cache.get(cacheKey);
  if (pending === undefined) {
    pending = (async () => {
      const wrapped = await getWrappedDek(
        row.tenantId,
        row.logId,
        subjectKey,
        row.dekGeneration,
        env.DB
      );
      return wrapped === null
        ? null
        : existingEventDek(env, row.tenantId, row.logId, subjectKey, row.dekGeneration, wrapped);
    })();
    cache.set(cacheKey, pending);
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
  let encrypted = row.deferredPayload ?? null;
  if (encrypted === null) {
    await requireR2Reads(env);
    const object = await env.EVENTS.get(payloadKey(row.tenantId, row.logId, row.eventId));
    if (object === null) return false;
    encrypted = new Uint8Array(await object.arrayBuffer());
  }
  const plaintext = await decryptPayload(dek, row.logId, row.eventId, encrypted);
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
  now: number,
  options: { deferPayload?: boolean } = {}
): Promise<string[]> {
  const deferPayload = options.deferPayload ?? false;
  if (!deferPayload) await requireR2Writes(env);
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

  const generationCache = new Map<string, Promise<number>>();
  const getNewDek = (subjectKey: string, generation: number): Promise<Uint8Array> => {
    const cacheKey = `${subjectKey}\u0000${generation}`;
    let value = newDekCache.get(cacheKey);
    if (value === undefined) {
      value = eventDek(env, log.tenantId, log.logId, subjectKey, generation, now);
      newDekCache.set(cacheKey, value);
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
    let generationPromise = generationCache.get(subjectKey);
    if (generationPromise === undefined) {
      generationPromise = currentDekGeneration(log.tenantId, log.logId, subjectKey, env.DB);
      generationCache.set(subjectKey, generationPromise);
    }
    const generation = await generationPromise;
    const dek = await getNewDek(subjectKey, generation);
    const encrypted = await encryptPayload(
      dek,
      log.logId,
      eventId,
      jcsBytes({ event, salt: encodeHex(salt) })
    );
    if (deferPayload && encrypted.byteLength > 16 * 1024) {
      throw new HttpFailure(413, "payload_too_large");
    }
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
      dekGeneration: generation,
      status: "pending",
      logIndex: null,
      createdAt: now,
      expiresAt: now + log.retentionDays * 86_400_000,
      deferredPayload: deferPayload ? encrypted : null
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
      insertedRows
        .filter((row) => row.deferredPayload === null)
        .map(async (row) => {
          const encrypted = encryptedById.get(row.eventId);
          if (encrypted === undefined) throw new Error("Missing encrypted event payload");
          await requireR2Writes(env);
          await env.EVENTS.put(payloadKey(row.tenantId, row.logId, row.eventId), encrypted);
        })
    );
    const failedWrite = writes.find((result) => result.status === "rejected");
    if (failedWrite?.status === "rejected") throw failedWrite.reason;
    for (const row of insertedRows) pending.set(row.eventId, queueMessage(row));
    if (pending.size > 0) {
      const messages = [...pending.values()].map((body) => ({ body }));
      if (!deferPayload) {
        await env.INGEST.sendBatch(messages);
      } else {
        try {
          await env.INGEST.sendBatch(messages);
        } catch (error) {
          console.error({
            event: "console_action_enqueue_failed",
            tenantId: log.tenantId,
            logId: log.logId,
            eventIds: [...pending.keys()],
            error
          });
        }
      }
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

export async function storePendingConsoleAction(
  env: Env,
  log: LogRow,
  event: HostedEvent,
  now: number
): Promise<string> {
  const [eventId] = await storeHostedEvents(env, log, [event], now, { deferPayload: true });
  if (eventId === undefined) throw new Error("Missing deferred console action ID");
  return eventId;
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
  await requireR2Writes(env);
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
  const pairRows = await getCommitEventsByCommitments(
    log.tenantId,
    log.logId,
    [...unique.values()].map((event) => event.c),
    env.DB
  );
  const existingByPair = new Map(
    pairRows.map((row) => [`${row.commitment}\u0000${Math.floor(row.eventTs / 1000)}`, row])
  );
  const pairIdByKey = new Map<string, string>();
  const resolvedIds = new Map<string, string>();
  const newRows: AuditEventRow[] = [];
  const pending = new Map<string, QueueMessage>();
  for (const [eventId, event] of unique) {
    const existing = existingById.get(eventId);
    if (existing !== undefined) {
      if (!sameCommitEvent(existing, event)) {
        throw new HttpFailure(409, "idempotency_conflict");
      }
      pairIdByKey.set(`${event.c}\u0000${Math.floor(event.t / 1000)}`, eventId);
      resolvedIds.set(eventId, eventId);
      if (existing.status !== "integrated") pending.set(eventId, queueMessage(existing));
      continue;
    }
    const pairKey = `${event.c}\u0000${Math.floor(event.t / 1000)}`;
    const pairRow = existingByPair.get(pairKey);
    if (pairRow !== undefined) {
      resolvedIds.set(eventId, pairRow.eventId);
      pairIdByKey.set(pairKey, pairRow.eventId);
      if (pairRow.status !== "integrated") pending.set(pairRow.eventId, queueMessage(pairRow));
      continue;
    }
    const pendingPair = pairIdByKey.get(pairKey);
    if (pendingPair !== undefined) {
      resolvedIds.set(eventId, pendingPair);
      continue;
    }
    pairIdByKey.set(pairKey, eventId);
    resolvedIds.set(eventId, eventId);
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
      dekGeneration: 0,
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
      const racedPairs = await getCommitEventsByCommitments(
        log.tenantId,
        log.logId,
        newRows.filter((_row, index) => inserted[index] !== true).map((row) => row.commitment),
        env.DB
      );
      const racedByPair = new Map(
        racedPairs.map((row) => [`${row.commitment}\u0000${Math.floor(row.eventTs / 1000)}`, row])
      );
      for (const eventId of racedIds) {
        const attempted = newRows.find((item) => item.eventId === eventId);
        const row =
          attempted === undefined
            ? undefined
            : (racedById.get(eventId) ??
              racedByPair.get(
                `${attempted.commitment}\u0000${Math.floor(attempted.eventTs / 1000)}`
              ));
        const event = unique.get(eventId);
        if (
          row === undefined ||
          event === undefined ||
          row.mode !== "commit" ||
          row.commitment !== event.c ||
          Math.floor(row.eventTs / 1000) !== Math.floor(event.t / 1000)
        ) {
          throw new HttpFailure(409, "idempotency_conflict");
        }
        resolvedIds.set(eventId, row.eventId);
        if (row.status !== "integrated") pending.set(row.eventId, queueMessage(row));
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
  return requested.map((item) => resolvedIds.get(item.eventId) ?? item.eventId);
}

export async function decryptEventPayload(
  env: Env,
  row: AuditEventRow,
  cache: DekCache = new Map(),
  now = Date.now()
): Promise<{ event: Record<string, unknown>; salt: string } | { erased: true }> {
  if (row.expiresAt <= now) return { erased: true };
  const dek = await cachedExistingDek(env, row, cache);
  if (dek === null) {
    if (row.subjectHash !== null) {
      const erasure = await getErasure(row.tenantId, row.logId, row.subjectHash, env.DB);
      if (erasure !== null && row.dekGeneration < erasure.destroyedGeneration) {
        return { erased: true };
      }
    }
    throw new Error("Hosted event DEK is unavailable");
  }
  let encrypted = row.deferredPayload ?? null;
  if (encrypted === null) {
    await requireR2Reads(env);
    const object = await env.EVENTS.get(payloadKey(row.tenantId, row.logId, row.eventId));
    if (object === null) {
      if (row.expiresAt <= now) return { erased: true };
      throw new Error("Hosted event payload is unavailable");
    }
    encrypted = new Uint8Array(await object.arrayBuffer());
  }
  const plaintext = await decryptPayload(dek, row.logId, row.eventId, encrypted);
  const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    typeof (parsed as { salt?: unknown }).salt !== "string" ||
    !/^[0-9a-f]{64}$/u.test((parsed as { salt: string }).salt) ||
    (parsed as { event?: unknown }).event === undefined
  ) {
    throw new Error("Hosted event payload is malformed");
  }
  const result = parsed as { event: Record<string, unknown>; salt: string };
  if (
    !verifyCommitment(
      result.event,
      Uint8Array.from(result.salt.match(/../gu) ?? [], (part) => parseInt(part, 16)),
      row.commitment
    )
  ) {
    throw new Error("Hosted event commitment does not verify");
  }
  return result;
}
