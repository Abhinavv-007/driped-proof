import { encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  alertEventTimestamps,
  claimAlertEventWindow,
  countAlertEventsInWindow,
  getEventsByIds,
  listAlerts
} from "./data.js";
import { decryptAlertSecret, deriveKek } from "./crypto.js";
import type { AlertsMessage, AlertRow, AuditEventRow, Env } from "./types.js";

const encoder = new TextEncoder();
const ALERT_JOB_QUERY_BUDGET = 128;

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
  windowMs: number
): { from: number; to: number; count: number } | null {
  const sorted = [...timestamps].sort((left, right) => left - right);
  let start = 0;
  let maximum: { from: number; to: number; count: number } | null = null;
  for (let end = 0; end < sorted.length; end += 1) {
    while (sorted[end]! - sorted[start]! > windowMs) start += 1;
    if (sorted[start]! <= eventTs && eventTs <= sorted[end]!) {
      const count = end - start + 1;
      if (maximum === null || count > maximum.count) {
        maximum = { from: sorted[start]!, to: sorted[start]! + windowMs, count };
      }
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
  const window = windowContainingEvent(timestamps, event.eventTs, windowMs);
  if (window === null || window.count < alert.threshold) return 1;
  const count = await countAlertEventsInWindow(
    event.tenantId,
    event.logId,
    alert.action,
    window.from,
    window.to,
    actor,
    env.DB
  );
  if (count < alert.threshold) return 2;
  const nowSeconds = Math.floor(now / 1000);
  if (
    !(await claimAlertEventWindow(
      alert.alertId,
      await alertActorKey(env, event.tenantId, actor),
      window.from,
      window.to,
      env.DB
    ))
  ) {
    return 3;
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
  return 3;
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
      if (remainingQueryBudget < 3) {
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
