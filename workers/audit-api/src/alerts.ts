import { encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  alertEventTimestamps,
  claimAlertEventWindow,
  countAlertEventsInWindow,
  getEventsByIds,
  listAlerts,
  overlappingAlertFireWindows
} from "./data.js";
import { decryptAlertSecret, deriveKek } from "./crypto.js";
import type { AlertsMessage, AlertRow, AuditEventRow, Env } from "./types.js";

const encoder = new TextEncoder();
const ALERT_JOB_QUERY_BUDGET = 128;
const ALERT_EVALUATION_MAX_QUERIES = 4;

async function alertActorKey(
  env: Env,
  tenantId: string,
  actor: string | null | undefined
): Promise<string> {
  if (actor === undefined) return "";
  const value = actor === null ? "\u0000" : `\u0001${actor}`;
  return encodeHex(
    hmac(sha256, await deriveKek(env, tenantId, "alert-actor/v1"), encoder.encode(value))
  );
}

function windowContainingEvent(
  timestamps: readonly number[],
  eventTs: number,
  windowMs: number,
  threshold: number,
  firedWindows: ReadonlyArray<{ windowFrom: number; windowTo: number }>
): { from: number; to: number; count: number } | null {
  const sorted = [...timestamps].sort((left, right) => left - right);
  const eventStarts = new Set(sorted);
  const candidateStarts = new Set<number>([eventTs - windowMs, eventTs]);
  for (const timestamp of sorted) {
    candidateStarts.add(timestamp);
    candidateStarts.add(timestamp + 1);
    candidateStarts.add(timestamp - windowMs);
    candidateStarts.add(timestamp - windowMs + 1);
  }
  for (const firedWindow of firedWindows) {
    candidateStarts.add(firedWindow.windowFrom - windowMs - 1);
    candidateStarts.add(firedWindow.windowTo + 1);
  }
  const starts = [...candidateStarts]
    .filter((start) => start >= eventTs - windowMs && start <= eventTs)
    .sort((left, right) => left - right);
  let firstIncluded = 0;
  let firstExcluded = 0;
  let maximum: { from: number; to: number; count: number } | null = null;
  let maximumStartsAtEvent = false;
  for (const from of starts) {
    const to = from + windowMs;
    while (firstIncluded < sorted.length && sorted[firstIncluded]! < from) firstIncluded += 1;
    if (firstExcluded < firstIncluded) firstExcluded = firstIncluded;
    while (firstExcluded < sorted.length && sorted[firstExcluded]! <= to) firstExcluded += 1;
    const count = firstExcluded - firstIncluded;
    if (count < threshold) continue;
    if (
      firedWindows.some(
        (firedWindow) => from <= firedWindow.windowTo && to >= firedWindow.windowFrom
      )
    ) {
      continue;
    }
    const startsAtEvent = eventStarts.has(from);
    if (
      maximum === null ||
      count > maximum.count ||
      (count === maximum.count && startsAtEvent && !maximumStartsAtEvent)
    ) {
      maximum = { from, to, count };
      maximumStartsAtEvent = startsAtEvent;
    }
  }
  return maximum;
}

async function evaluateAlert(
  env: Env,
  event: AuditEventRow,
  now: number,
  alert: AlertRow
): Promise<number> {
  if (event.action === null || alert.action !== event.action) return 0;
  const actor = alert.perActor ? event.actor : undefined;
  const windowMs = alert.windowSeconds * 1000;
  const timestamps = await alertEventTimestamps(
    event.tenantId,
    event.logId,
    alert.action,
    event.eventTs,
    windowMs,
    actor,
    alert.threshold,
    env.DB
  );
  if (timestamps.length < alert.threshold) return 1;
  const actorKey = await alertActorKey(env, event.tenantId, actor);
  const firedWindows = await overlappingAlertFireWindows(
    alert.alertId,
    actorKey,
    event.eventTs - windowMs,
    event.eventTs + windowMs,
    env.DB
  );
  const window = windowContainingEvent(
    timestamps,
    event.eventTs,
    windowMs,
    alert.threshold,
    firedWindows
  );
  if (window === null) return 2;
  const count = await countAlertEventsInWindow(
    event.tenantId,
    event.logId,
    alert.action,
    window.from,
    window.to,
    actor,
    env.DB
  );
  if (count < alert.threshold) return 3;
  const nowSeconds = Math.floor(now / 1000);
  if (
    !(await claimAlertEventWindow(
      alert.alertId,
      actorKey,
      window.from,
      window.to,
      nowSeconds,
      env.DB
    ))
  ) {
    return 4;
  }
  const secret = await decryptAlertSecret(
    env,
    event.tenantId,
    alert.alertId,
    alert.encryptedSecret
  );
  const body = JSON.stringify({
    alertId: alert.alertId,
    action: alert.action,
    count,
    windowSeconds: alert.windowSeconds,
    ...(typeof actor === "string" ? { actor } : {})
  });
  const timestamp = String(nowSeconds);
  const signedMessage = encoder.encode(`${timestamp}.${body}`);
  const signature = encodeHex(hmac(sha256, secret, signedMessage));
  try {
    await fetch(alert.webhookUrl, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
      headers: {
        "content-type": "application/json",
        "x-driped-signature": `t=${timestamp},v1=${signature}`
      },
      body
    });
  } catch {
    // Delivery is intentionally at-most-once per alert window.
  }
  return 4;
}

export async function evaluateAlerts(
  env: Env,
  event: AuditEventRow,
  now: number,
  loadedAlerts?: readonly AlertRow[]
): Promise<void> {
  if (event.action === null) return;
  const alerts = loadedAlerts ?? (await listAlerts(event.tenantId, event.logId, env.DB));
  for (const alert of alerts) {
    await evaluateAlert(env, event, now, alert);
  }
}

export async function processAlertJob(env: Env, message: AlertsMessage): Promise<void> {
  const rows = await getEventsByIds(message.tenantId, message.logId, message.eventIds, env.DB);
  if (rows.some((event) => event.status !== "integrated")) {
    throw new Error("Alert job events are not integrated yet");
  }
  const eventsById = new Map(rows.map((event) => [event.eventId, event]));
  const activeAlerts = await listAlerts(message.tenantId, message.logId, env.DB);
  const alertsById = new Map(activeAlerts.map((alert) => [alert.alertId, alert]));
  const alertIds = message.alertIds ?? activeAlerts.map((alert) => alert.alertId);
  let remainingQueryBudget = ALERT_JOB_QUERY_BUDGET - Math.ceil(message.eventIds.length / 88) - 1;
  let eventCursor = message.eventCursor ?? 0;
  let ruleCursor = message.ruleCursor ?? 0;

  for (; eventCursor < message.eventIds.length; eventCursor += 1) {
    const event = eventsById.get(message.eventIds[eventCursor] ?? "");
    if (event === undefined || event.action === null) {
      ruleCursor = 0;
      continue;
    }
    for (; ruleCursor < alertIds.length; ruleCursor += 1) {
      const alert = alertsById.get(alertIds[ruleCursor] ?? "");
      if (alert === undefined || alert.action !== event.action) continue;
      if (remainingQueryBudget < ALERT_EVALUATION_MAX_QUERIES) {
        await env.AUDIT_EXPORT.send({
          ...message,
          eventCursor,
          ruleCursor
        });
        return;
      }
      remainingQueryBudget -= await evaluateAlert(env, event, message.evaluatedAt, alert);
    }
    ruleCursor = 0;
  }
}
