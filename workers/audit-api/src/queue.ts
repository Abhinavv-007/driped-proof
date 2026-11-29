import { encodeEntry, verifyReceipt, type LogEntry } from "@driped/proof";
import {
  updateIntegratedEvents,
  pendingEvents,
  listAlerts,
  listPendingEvents,
  recordDeadLetter,
  markExportFailed,
  deleteEvents
} from "./data.js";
import { evaluateAlerts } from "./alerts.js";
import { processAuditExport } from "./export.js";
import type { Env, QueueMessage } from "./types.js";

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
    const rows = await pendingEvents(
      first.tenantId,
      first.logId,
      group.map((message) => message.eventId),
      env.DB
    );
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
    const alerts = await listAlerts(first.tenantId, first.logId, env.DB);
    const integratedRows = [...integratedByIndex.entries()].map(([index, row]) => ({
      ...row,
      status: "integrated" as const,
      logIndex: index
    }));
    await updateIntegratedEvents(integratedRows, env.DB);
    for (const row of integratedRows) {
      await evaluateAlerts(env, row, now, alerts);
    }
  }
}

export async function consumeQueue(batch: MessageBatch<QueueMessage>, env: Env): Promise<void> {
  if (batch.queue === "audit-export-dlq") {
    for (const message of batch.messages) {
      await markExportFailed((message.body as unknown as { exportId: string }).exportId, env.DB);
      message.ack();
    }
    return;
  }
  if (batch.queue === "audit-export") {
    for (const message of batch.messages) {
      try {
        await processAuditExport(env, message.body as unknown as { exportId: string });
        message.ack();
      } catch {
        message.retry();
      }
    }
    return;
  }
  if (batch.queue === "audit-ingest-dlq") {
    for (const message of batch.messages) {
      await recordDeadLetter(
        message.body.tenantId,
        message.body.logId,
        message.body.eventId,
        Date.now(),
        env.DB
      );
      message.ack();
    }
    return;
  }
  const groups = new Map<string, Message<QueueMessage>[]>();
  for (const message of batch.messages) {
    const key = `${message.body.tenantId}\u0000${message.body.logId}`;
    const group = groups.get(key) ?? [];
    group.push(message);
    groups.set(key, group);
  }
  for (const group of groups.values()) {
    const bodies = group.map((message) => message.body);
    try {
      await processQueueMessages(env, bodies);
      for (const message of group) message.ack();
    } catch {
      for (const message of group) message.retry();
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
