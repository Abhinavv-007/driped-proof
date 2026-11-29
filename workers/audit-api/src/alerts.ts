import { encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  alertEventTimestamps,
  claimAlertWindow,
  countAlertEventsInWindow,
  listAlerts
} from "./data.js";
import { decryptAlertSecret } from "./crypto.js";
import type { AlertRow, AuditEventRow, Env } from "./types.js";

const encoder = new TextEncoder();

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
        maximum = { from: sorted[start]!, to: sorted[end]!, count };
      }
    }
  }
  return maximum;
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
    if (alert.action !== event.action) continue;
    const actor = alert.perActor ? (event.actor ?? undefined) : undefined;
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
    if (window === null || window.count < alert.threshold) continue;
    const count = await countAlertEventsInWindow(
      event.tenantId,
      event.logId,
      alert.action,
      window.from,
      window.to,
      actor,
      env.DB
    );
    if (count < alert.threshold) continue;
    const nowSeconds = Math.floor(now / 1000);
    const windowStart = Math.floor(nowSeconds / alert.windowSeconds) * alert.windowSeconds;
    if (!(await claimAlertWindow(alert.alertId, windowStart, nowSeconds, env.DB))) continue;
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
      ...(actor === undefined ? {} : { actor })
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
  }
}
