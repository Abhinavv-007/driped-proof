import {
  decodeBase64,
  encodeBase64,
  encodeHex,
  jcsBytes,
  parseCheckpoint,
  rootFromLeaves,
  verifyCheckpoint,
  verifyConsistency,
  verifyReceipt
} from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { zipSync } from "fflate";
import { HttpFailure } from "@driped/worker-kit";
import { decryptEventPayload } from "./events.js";
import { eventsForExport } from "./data.js";
import { auditOrigin } from "./queue.js";
import type { Env, LogRow } from "./types.js";

const MAX_EXPORT_EVENTS = 100_000;
const MAX_EXPORT_BYTES = 50 * 1024 * 1024;
const encoder = new TextEncoder();

export async function buildAuditBundle(
  env: Env,
  log: LogRow,
  from?: number,
  to?: number
): Promise<Uint8Array> {
  const rows = await eventsForExport(log.tenantId, log.logId, from, to, MAX_EXPORT_EVENTS, env.DB);
  if (rows.length > MAX_EXPORT_EVENTS) {
    throw new HttpFailure(413, "export_too_large");
  }
  const origin = auditOrigin(log.logId);
  const verifierKey = await env.PROOF.verifierKey(origin);
  const files: Record<string, Uint8Array> = {
    "VERIFY.md": encoder.encode(
      `# Driped Audit export\n\nVerify with \`driped-verify audit bundle.zip --log-key ${verifierKey}\` or \`python -m driped_verify audit bundle.zip --log-key ${verifierKey}\`.\n`
    )
  };
  let expandedSize = Object.values(files).reduce((total, bytes) => total + bytes.length, 0);
  const signedCheckpoints = new Map<string, { size: bigint; root: Uint8Array }>();
  const eventChunk: Record<string, unknown>[] = [];
  const receiptChunk: unknown[] = [];
  let chunkIndex = 0;
  const flushChunk = (): void => {
    if (eventChunk.length === 0) return;
    const filename = String(chunkIndex).padStart(6, "0");
    const eventBytes = jcsBytes(eventChunk);
    const receiptBytes = jcsBytes(receiptChunk);
    expandedSize += eventBytes.length + receiptBytes.length;
    if (expandedSize > MAX_EXPORT_BYTES) {
      throw new HttpFailure(413, "export_too_large");
    }
    files[`events/${filename}.json`] = eventBytes;
    files[`receipts/${filename}.json`] = receiptBytes;
    eventChunk.length = 0;
    receiptChunk.length = 0;
    chunkIndex += 1;
  };
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index];
    if (row === undefined || row.logIndex === null)
      throw new Error("Integrated event is missing its index");
    const receipt = await env.PROOF.receipt(origin, row.logIndex);
    const verified = verifyReceipt(receipt, [verifierKey], {
      expectedOrigin: origin,
      expectedCommitment: row.commitment
    });
    if (!verified.ok) throw new Error(`Proof receipt failed verification: ${verified.reason}`);
    const checkpoint = parseCheckpoint(receipt.checkpoint);
    signedCheckpoints.set(`${checkpoint.size}:${encodeBase64(checkpoint.root)}`, {
      size: checkpoint.size,
      root: checkpoint.root
    });
    const payload = log.mode === "hosted" ? await decryptEventPayload(env, row) : null;
    if (log.mode === "hosted") {
      eventChunk.push(
        payload === null
          ? {
              id: row.eventId,
              erased: true,
              c: row.commitment,
              t: row.eventTs
            }
          : { id: row.eventId, event: payload.event, salt: payload.salt }
      );
    } else {
      eventChunk.push({
        id: row.eventId,
        c: row.commitment,
        t: row.eventTs,
        ...(row.source === null ? {} : { source: row.source }),
        ...(row.seq === null ? {} : { seq: row.seq })
      });
    }
    receiptChunk.push(receipt);
    if (eventChunk.length === 1000) flushChunk();
  }
  flushChunk();

  if (rows.length === 0) {
    const consistencyBytes = jcsBytes({
      checkpoint: null,
      fromSize: 0,
      fromRoot: encodeBase64(rootFromLeaves([])),
      paths: []
    });
    expandedSize += consistencyBytes.length;
    files["consistency.json"] = consistencyBytes;
  } else {
    const latestResult = await env.PROOF.consistency(origin, 0n);
    const latest = parseCheckpoint(latestResult.checkpoint);
    const latestVerified = verifyCheckpoint(latestResult.checkpoint, [verifierKey]);
    if (latestVerified.checkpoint.origin !== origin) {
      throw new Error("Latest Proof Core checkpoint origin mismatch");
    }
    const paths: Array<{ size: number; root: string; proof: string[] }> = [];
    for (const value of signedCheckpoints.values()) {
      if (value.size > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error("Audit checkpoint size exceeds the supported export range");
      }
      const result = await env.PROOF.consistency(origin, value.size);
      const current = parseCheckpoint(result.checkpoint);
      if (
        current.size !== latest.size ||
        encodeBase64(current.root) !== encodeBase64(latest.root)
      ) {
        throw new Error("Audit log changed while its export was being built");
      }
      const proof = result.proof.map(decodeBase64);
      if (!verifyConsistency(value.size, latest.size, value.root, latest.root, proof)) {
        throw new Error("Audit export consistency proof does not verify");
      }
      paths.push({
        size: Number(value.size),
        root: encodeBase64(value.root),
        proof: result.proof
      });
    }
    const consistencyBytes = jcsBytes({
      checkpoint: latestResult.checkpoint,
      fromSize: 0,
      fromRoot: encodeBase64(rootFromLeaves([])),
      proof: latestResult.proof,
      paths
    });
    expandedSize += consistencyBytes.length;
    files["consistency.json"] = consistencyBytes;
  }

  const hashes = Object.fromEntries(
    Object.entries(files)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([path, bytes]) => [path, encodeHex(sha256(bytes))])
  );
  const manifestBytes = jcsBytes({
    v: 1,
    logId: log.logId,
    origin,
    mode: log.mode,
    files: hashes
  });
  expandedSize += manifestBytes.length;
  if (expandedSize > MAX_EXPORT_BYTES) {
    throw new HttpFailure(413, "export_too_large");
  }
  files["manifest.json"] = manifestBytes;
  const archive = zipSync(files, { level: 6 });
  if (archive.length > MAX_EXPORT_BYTES) {
    throw new HttpFailure(413, "export_too_large");
  }
  return archive;
}
