import { encodeEntry, verifyReceipt, type LogEntry } from "@driped/proof";
import { updateEventStatus, pendingEvents, listPendingEvents, recordDeadLetter } from "./data.js";
import { evaluateAlerts } from "./alerts.js";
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
    for (let index = 0; index < rows.length; index += 1) {
      const row = rows[index];
      const receipt = receipts[index];
      if (row === undefined || receipt === undefined) throw new Error("Missing Proof receipt");
      const verified = verifyReceipt(receipt, [key], {
        expectedOrigin: origin,
        expectedCommitment: row.commitment
      });
      if (!verified.ok) throw new Error(`Proof receipt failed verification: ${verified.reason}`);
      await updateEventStatus(
        row.tenantId,
        row.logId,
        row.eventId,
        "integrated",
        receipt.index,
        env.DB
      );
      await evaluateAlerts(env, { ...row, status: "integrated", logIndex: receipt.index }, now);
    }
  }
}

export async function consumeQueue(batch: MessageBatch<QueueMessage>, env: Env): Promise<void> {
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
  for (const row of rows) {
    await env.INGEST.send({ tenantId: row.tenantId, logId: row.logId, eventId: row.eventId });
  }
  return rows.length;
}
