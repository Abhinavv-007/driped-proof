import { encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { claimAlertWindow, countEventsForAlert, listAlerts } from "./data.js";
import { decryptAlertSecret } from "./crypto.js";
import type { AlertRow, AuditEventRow, Env } from "./types.js";

const encoder = new TextEncoder();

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
    const count = await countEventsForAlert(
      event.tenantId,
      event.logId,
      alert.action,
      event.eventTs - alert.windowSeconds * 1000,
      event.eventTs,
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
