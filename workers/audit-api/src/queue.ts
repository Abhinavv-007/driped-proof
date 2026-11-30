import { encodeEntry, verifyReceipt, type LogEntry } from "@driped/proof";
import {
  clearDeferredPayload,
  deferredPayloadIsActive,
  expiredEvents,
  expireEventMetadata,
  expireHostedExportsForEvent,
  updateIntegratedEvents,
  pendingEvents,
  listAlerts,
  listPendingEvents,
  recordDeadLetter,
  markExportFailed,
  staleBuildingExports,
  touchStaleBuildingExport,
  deleteEvents
} from "./data.js";
import { processAlertJob } from "./alerts.js";
import { processAuditExport } from "./export.js";
import { payloadKey } from "./events.js";
import type { AuditEventRow, AuditExportMessage, Env, QueueMessage } from "./types.js";
import { HttpFailure } from "@driped/worker-kit";
import { r2Budget, requireR2Writes } from "./r2-budget.js";

const RETENTION_CHUNK_SIZE = 200;
const RETENTION_CHUNK_QUERY_COST = 1 + RETENTION_CHUNK_SIZE * 2;
export const SCHEDULED_D1_QUERY_BUDGET = 1_000;
export const EXPIRED_EXPORT_CLEANUP_LIMIT = 100;
export const ALERT_FIRE_PRUNE_QUERY_COST = 1;
export const SCHEDULED_CLEANUP_QUERY_RESERVE =
  1 + EXPIRED_EXPORT_CLEANUP_LIMIT + ALERT_FIRE_PRUNE_QUERY_COST;

export async function drainExpiredEvents(
  env: Env,
  now = Date.now(),
  queryBudget = SCHEDULED_D1_QUERY_BUDGET,
  scheduledCleanupQueryReserve = SCHEDULED_CLEANUP_QUERY_RESERVE
): Promise<boolean> {
  let remainingBudget = queryBudget;
  let backlogRemains = false;

  while (remainingBudget - scheduledCleanupQueryReserve >= RETENTION_CHUNK_QUERY_COST) {
    const rows = await expiredEvents(now, RETENTION_CHUNK_SIZE + 1, env.DB);
    remainingBudget -= 1;
    const chunk = rows.slice(0, RETENTION_CHUNK_SIZE);
    for (const row of chunk) {
      await env.EVENTS.delete(payloadKey(row.tenantId, row.logId, row.eventId));
      if (row.mode === "hosted") {
        await expireHostedExportsForEvent(row.tenantId, row.logId, row.eventTs, env.DB);
        remainingBudget -= 1;
      }
      await expireEventMetadata(row.tenantId, row.logId, row.eventId, env.DB);
      remainingBudget -= 1;
    }
    backlogRemains = rows.length > chunk.length;
    if (!backlogRemains) return false;
  }

  if (!backlogRemains && remainingBudget - scheduledCleanupQueryReserve >= 1) {
    backlogRemains = (await expiredEvents(now, 1, env.DB)).length > 0;
  }
  if (backlogRemains) await env.AUDIT_EXPORT.send({ type: "retention" });
  return backlogRemains;
}

export function auditOrigin(logId: string): string {
  return `proof.driped.in/audit/${logId}`;
}

export function auditEntry(commitment: string, timestamp: number): Uint8Array {
  const entry: LogEntry = {
    v: 1,
    kind: "audit.event",
    t: Math.floor(timestamp / 1000),
    c: commitment
  };
  return encodeEntry(entry);
}

export async function processQueueMessages(
  env: Env,
  messages: readonly QueueMessage[],
  now = Date.now()
): Promise<void> {
  const groups = new Map<string, QueueMessage[]>();
  for (const message of messages) {
    const key = `${message.tenantId}\u0000${message.logId}`;
    const group = groups.get(key) ?? [];
    group.push(message);
    groups.set(key, group);
  }
  for (const group of groups.values()) {
    const first = group[0];
    if (first === undefined) continue;
    const pendingRows = await pendingEvents(
      first.tenantId,
      first.logId,
      group.map((message) => message.eventId),
      env.DB
    );
    if (pendingRows.length === 0) continue;
    const rows: AuditEventRow[] = [];
    for (const row of pendingRows) {
      const deferredPayload = row.deferredPayload;
      if (deferredPayload === null || deferredPayload === undefined) {
        rows.push(row);
        continue;
      }
      await requireR2Writes(env);
      const key = payloadKey(row.tenantId, row.logId, row.eventId);
      await env.EVENTS.put(key, deferredPayload);
      const cleared = await clearDeferredPayload(
        row.tenantId,
        row.logId,
        row.eventId,
        deferredPayload,
        now,
        env.DB
      );
      if (!cleared) {
        const active = await deferredPayloadIsActive(
          row.tenantId,
          row.logId,
          row.eventId,
          now,
          env.DB
        );
        if (!active) await env.EVENTS.delete(key);
        continue;
      }
      rows.push({ ...row, deferredPayload: null });
    }
    if (rows.length === 0) continue;
    const origin = auditOrigin(first.logId);
    const entries = rows.map((row) => auditEntry(row.commitment, row.eventTs));
    const receipts = await env.PROOF.append(origin, entries);
    if (receipts.length !== rows.length)
      throw new Error("Proof Core returned the wrong receipt count");
    const key = await env.PROOF.verifierKey(origin);
    const receiptByCommitment = new Map<string, Map<number, (typeof receipts)[number]>>();
    for (let index = 0; index < rows.length; index += 1) {
      const row = rows[index];
      const receipt = receipts[index];
      if (row === undefined || receipt === undefined) throw new Error("Missing Proof receipt");
      const verified = verifyReceipt(receipt, [key], {
        expectedOrigin: origin,
        expectedCommitment: row.commitment
      });
      if (!verified.ok) throw new Error(`Proof receipt failed verification: ${verified.reason}`);
      const byTime = receiptByCommitment.get(row.commitment) ?? new Map();
      const second = Math.floor(row.eventTs / 1000);
      if (!byTime.has(second)) byTime.set(second, receipt);
      receiptByCommitment.set(row.commitment, byTime);
    }
    const integratedByIndex = new Map<number, (typeof rows)[number]>();
    const duplicateIds: string[] = [];
    for (const row of rows) {
      const receipt = receiptByCommitment.get(row.commitment)?.get(Math.floor(row.eventTs / 1000));
      if (receipt === undefined) throw new Error("Missing Proof receipt for commitment");
      const previous = integratedByIndex.get(receipt.index);
      if (previous !== undefined) {
        if (
          previous.commitment !== row.commitment ||
          Math.floor(previous.eventTs / 1000) !== Math.floor(row.eventTs / 1000)
        ) {
          throw new Error("Proof Core reused an index for different commitments");
        }
        duplicateIds.push(row.eventId);
      } else {
        integratedByIndex.set(receipt.index, row);
      }
    }
    if (duplicateIds.length > 0)
      await deleteEvents(first.tenantId, first.logId, duplicateIds, env.DB);
    const integratedRows = [...integratedByIndex.entries()].map(([index, row]) => ({
      ...row,
      status: "integrated" as const,
      logIndex: index
    }));
    const alerts = await listAlerts(first.tenantId, first.logId, env.DB);
    const alertIds = alerts
      .filter((alert) => integratedRows.some((row) => row.action === alert.action))
      .map((alert) => alert.alertId);
    if (alertIds.length > 0) {
      await env.AUDIT_EXPORT.send({
        type: "alerts",
        tenantId: first.tenantId,
        logId: first.logId,
        eventIds: integratedRows.map((row) => row.eventId),
        alertIds,
        evaluatedAt: now
      });
    }
    await updateIntegratedEvents(integratedRows, env.DB);
  }
}

export async function consumeQueue(
  batch: MessageBatch<QueueMessage | AuditExportMessage>,
  env: Env
): Promise<void> {
  if (batch.queue === "audit-export-dlq") {
    for (const message of batch.messages) {
      const body = message.body as unknown as AuditExportMessage;
      if ("exportId" in body) await markExportFailed(body.exportId, env.DB);
      else if ("type" in body && body.type === "alerts") {
        console.error({
          event: "alert_job_dropped",
          tenantId: body.tenantId,
          logId: body.logId,
          eventCount: Array.isArray(body.eventIds) ? body.eventIds.length : 0
        });
      }
      message.ack();
    }
    return;
  }
  if (batch.queue === "audit-export") {
    for (const message of batch.messages) {
      const body = message.body as unknown as AuditExportMessage;
      try {
        if ("type" in body && body.type === "retention") {
          await drainExpiredEvents(env);
        } else if ("type" in body && body.type === "alerts") {
          await processAlertJob(env, body);
        } else if ("exportId" in body) {
          await processAuditExport(env, body);
        } else {
          throw new Error("Unknown audit export job");
        }
        message.ack();
      } catch (error) {
        const quotaFailure =
          error instanceof HttpFailure &&
          (error.code === "storage_quota_reached" || error.code === "read_quota_reached");
        const remoteQuotaFailure =
          error instanceof Error &&
          (error.message === "storage_quota_reached" || error.message === "read_quota_reached");
        if ((quotaFailure || remoteQuotaFailure) && "exportId" in body) {
          message.ack();
        } else if (quotaFailure || remoteQuotaFailure) {
          message.retry({ delaySeconds: 3600 });
        } else {
          message.retry();
        }
      }
    }
    return;
  }
  if (batch.queue === "audit-ingest-dlq") {
    for (const message of batch.messages) {
      const body = message.body as QueueMessage;
      await recordDeadLetter(body.tenantId, body.logId, body.eventId, Date.now(), env.DB);
      message.ack();
    }
    return;
  }
  if (batch.queue === "audit-ingest" && (await r2Budget(env)).writesFrozen) {
    for (const message of batch.messages) message.retry({ delaySeconds: 3600 });
    return;
  }
  const groups = new Map<string, Message<QueueMessage | AuditExportMessage>[]>();
  for (const message of batch.messages) {
    const body = message.body as QueueMessage;
    const key = `${body.tenantId}\u0000${body.logId}`;
    const group = groups.get(key) ?? [];
    group.push(message);
    groups.set(key, group);
  }
  for (const group of groups.values()) {
    const bodies = group.map((message) => message.body as QueueMessage);
    try {
      await processQueueMessages(env, bodies);
      for (const message of group) message.ack();
    } catch (error) {
      const quotaFailure =
        error instanceof HttpFailure &&
        (error.code === "storage_quota_reached" || error.code === "read_quota_reached");
      const remoteQuotaFailure =
        error instanceof Error &&
        (error.message === "storage_quota_reached" || error.message === "read_quota_reached");
      for (const message of group) {
        if (quotaFailure || remoteQuotaFailure) message.retry({ delaySeconds: 3600 });
        else message.retry();
      }
    }
  }
}

export async function requeuePendingEvents(env: Env, now = Date.now()): Promise<number> {
  const rows = await listPendingEvents(now, 500, env.DB);
  for (let offset = 0; offset < rows.length; offset += 100) {
    const messages = rows
      .slice(offset, offset + 100)
      .map((row) => ({ body: { tenantId: row.tenantId, logId: row.logId, eventId: row.eventId } }));
    await env.INGEST.sendBatch(messages);
  }
  return rows.length;
}

export async function requeueStaleExports(env: Env, now = Date.now()): Promise<number> {
  const cutoff = now - 3_600_000;
  const stale = await staleBuildingExports(cutoff, 100, env.DB);
  let requeued = 0;
  for (const exported of stale) {
    if (!(await touchStaleBuildingExport(exported.exportId, cutoff, now, env.DB))) continue;
    await env.AUDIT_EXPORT.send({ exportId: exported.exportId });
    requeued += 1;
  }
  return requeued;
}
