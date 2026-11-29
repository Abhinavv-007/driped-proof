import { commit, encodeHex, jcsBytes, verifyCommitment } from "@driped/proof";
import { deleteEvent, getEvent, getWrappedDek, insertEvent, setEventPending } from "./data.js";
import { decryptPayload, encryptPayload, eventDek, subjectHash } from "./crypto.js";
import type { CommitEvent, HostedEvent } from "./validation.js";
import type { AuditEventRow, Env, LogRow } from "./types.js";
import { HttpFailure } from "@driped/worker-kit";
import { randomId } from "./crypto.js";

export function payloadKey(tenantId: string, logId: string, eventId: string): string {
  return `t/${tenantId}/${logId}/${eventId}`;
}

async function existingHostedEvent(
  env: Env,
  row: AuditEventRow,
  event: HostedEvent
): Promise<boolean> {
  if (row.subjectHash !== null) {
    const wrapped = await getWrappedDek(row.tenantId, row.logId, row.subjectHash, env.DB);
    if (wrapped === null) return true;
  }
  const subjectKey = row.subjectHash ?? "default";
  const wrapped = await getWrappedDek(row.tenantId, row.logId, subjectKey, env.DB);
  if (wrapped === null) return false;
  const dek = await eventDek(env, row.tenantId, row.logId, subjectKey, row.createdAt);
  const object = await env.EVENTS.get(payloadKey(row.tenantId, row.logId, row.eventId));
  if (object === null) return false;
  const bytes = new Uint8Array(await object.arrayBuffer());
  const plaintext = await decryptPayload(dek, row.logId, row.eventId, bytes);
  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)) as {
    event?: unknown;
    salt?: unknown;
  };
  if (parsed.salt === undefined || parsed.event === undefined) return false;
  const storedEvent = jcsBytes(parsed.event as Record<string, unknown>);
  const requestedEvent = jcsBytes(event);
  return (
    storedEvent.length === requestedEvent.length &&
    storedEvent.every((byte, index) => byte === requestedEvent[index])
  );
}

async function enqueueIfPending(env: Env, row: AuditEventRow): Promise<void> {
  if (row.status !== "integrated") {
    await env.INGEST.send({ tenantId: row.tenantId, logId: row.logId, eventId: row.eventId });
  }
}

export async function storeHostedEvent(
  env: Env,
  log: LogRow,
  event: HostedEvent,
  now: number
): Promise<string> {
  const eventId = event.id ?? randomId();
  const prior = await getEvent(log.tenantId, log.logId, eventId, env.DB);
  if (prior !== null) {
    if (prior.mode !== "hosted" || !(await existingHostedEvent(env, prior, event))) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    await enqueueIfPending(env, prior);
    return eventId;
  }

  const salt = crypto.getRandomValues(new Uint8Array(32));
  const { c } = commit(event, salt);
  const subject = typeof event.subject === "string" ? event.subject : undefined;
  const subjectDigest =
    subject === undefined ? null : await subjectHash(env, log.tenantId, subject);
  const subjectKey = subjectDigest ?? "default";
  const dek = await eventDek(env, log.tenantId, log.logId, subjectKey, now);
  const plaintext = jcsBytes({ event, salt: encodeHex(salt) });
  const encrypted = await encryptPayload(dek, log.logId, eventId, plaintext);
  const row: AuditEventRow = {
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
    status: "preparing",
    logIndex: null,
    createdAt: now,
    expiresAt: now + log.retentionDays * 86_400_000
  };
  if (!(await insertEvent(row, env.DB))) {
    const existing = await getEvent(log.tenantId, log.logId, eventId, env.DB);
    if (existing === null || !(await existingHostedEvent(env, existing, event))) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    await enqueueIfPending(env, existing);
    return eventId;
  }
  try {
    await env.EVENTS.put(payloadKey(log.tenantId, log.logId, eventId), encrypted);
    await setEventPending(log.tenantId, log.logId, eventId, env.DB);
    const pending = (await getEvent(log.tenantId, log.logId, eventId, env.DB)) ?? row;
    await enqueueIfPending(env, pending);
  } catch {
    await env.EVENTS.delete(payloadKey(log.tenantId, log.logId, eventId));
    await deleteEvent(log.tenantId, log.logId, eventId, env.DB);
    throw new HttpFailure(503, "ingest_unavailable");
  }
  return eventId;
}

export async function storeCommitEvent(
  env: Env,
  log: LogRow,
  event: CommitEvent,
  now: number
): Promise<string> {
  const eventId = event.id ?? randomId();
  const prior = await getEvent(log.tenantId, log.logId, eventId, env.DB);
  if (prior !== null) {
    if (prior.mode !== "commit" || prior.commitment !== event.c || prior.eventTs !== event.t) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    await enqueueIfPending(env, prior);
    return eventId;
  }
  const row: AuditEventRow = {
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
  };
  if (!(await insertEvent(row, env.DB))) {
    const existing = await getEvent(log.tenantId, log.logId, eventId, env.DB);
    if (
      existing === null ||
      existing.mode !== "commit" ||
      existing.commitment !== event.c ||
      existing.eventTs !== event.t
    ) {
      throw new HttpFailure(409, "idempotency_conflict");
    }
    await enqueueIfPending(env, existing);
    return eventId;
  }
  await env.INGEST.send({ tenantId: log.tenantId, logId: log.logId, eventId });
  return eventId;
}

export async function decryptEventPayload(
  env: Env,
  row: AuditEventRow
): Promise<{ event: Record<string, unknown>; salt: string } | null> {
  const subjectKey = row.subjectHash ?? "default";
  const wrapped = await getWrappedDek(row.tenantId, row.logId, subjectKey, env.DB);
  if (wrapped === null) return null;
  const object = await env.EVENTS.get(payloadKey(row.tenantId, row.logId, row.eventId));
  if (object === null) return null;
  const dek = await eventDek(env, row.tenantId, row.logId, subjectKey, row.createdAt);
  const bytes = new Uint8Array(await object.arrayBuffer());
  const plaintext = await decryptPayload(dek, row.logId, row.eventId, bytes);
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
