import { stat, readFile } from "node:fs/promises";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  decodeBase64,
  decodeHex,
  decodeEntry,
  encodeBase64,
  encodeHex,
  parseCheckpoint,
  verifyCheckpoint,
  verifyConsistency,
  verifyReceipt,
  verifyCommitment
} from "@driped/proof";
import { unzipSync } from "fflate";

export const MAX_AUDIT_BUNDLE_BYTES = 50 * 1024 * 1024;
const MAX_AUDIT_FILES = 200_000;

function safeZip(bytes: Uint8Array): void {
  let eocd = -1;
  for (let index = Math.max(0, bytes.length - 65_557); index <= bytes.length - 22; index += 1) {
    if (
      bytes[index] === 0x50 &&
      bytes[index + 1] === 0x4b &&
      bytes[index + 2] === 0x05 &&
      bytes[index + 3] === 0x06
    )
      eocd = index;
  }
  if (eocd < 0) throw new Error("Invalid ZIP archive");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const count = view.getUint16(eocd + 10, true);
  if (count < 1 || count > MAX_AUDIT_FILES) throw new Error("Audit bundle file count invalid");
  let offset = view.getUint32(eocd + 16, true);
  let expanded = 0;
  for (let index = 0; index < count; index += 1) {
    if (view.getUint32(offset, true) !== 0x02014b50) throw new Error("Invalid ZIP directory");
    if ((view.getUint16(offset + 8, true) & 1) !== 0)
      throw new Error("Encrypted ZIP entries are not supported");
    const size = view.getUint32(offset + 24, true);
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    const name = new TextDecoder("utf-8", { fatal: true }).decode(
      bytes.slice(offset + 46, offset + 46 + nameLength)
    );
    if (
      name.startsWith("/") ||
      name.includes("\\") ||
      name.split("/").some((part) => part === "" || part === ".." || part === ".")
    ) {
      throw new Error("Unsafe ZIP path");
    }
    expanded += size;
    if (expanded > MAX_AUDIT_BUNDLE_BYTES)
      throw new Error("Audit bundle expands beyond the size limit");
    offset += 46 + nameLength + extraLength + commentLength;
  }
}

export async function verifyAuditBundleFile(path: string, logKey: string): Promise<void> {
  const info = await stat(path);
  if (info.size > MAX_AUDIT_BUNDLE_BYTES) throw new Error("Audit bundle exceeds the size limit");
  const bytes = new Uint8Array(await readFile(path));
  safeZip(bytes);
  const files = unzipSync(bytes);
  const readJson = (name: string): unknown => {
    const file = files[name];
    if (file === undefined) throw new Error(`Missing ${name}`);
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(file)) as unknown;
  };
  const manifest = readJson("manifest.json");
  if (
    manifest === null ||
    typeof manifest !== "object" ||
    Array.isArray(manifest) ||
    (manifest as Record<string, unknown>).v !== 1
  )
    throw new Error("Invalid Audit manifest");
  const infoRecord = manifest as Record<string, unknown>;
  const logId = infoRecord.logId;
  const origin = infoRecord.origin;
  const mode = infoRecord.mode;
  const declared = infoRecord.files;
  if (
    typeof logId !== "string" ||
    origin !== `proof.driped.in/audit/${logId}` ||
    !["hosted", "commit"].includes(String(mode)) ||
    declared === null ||
    typeof declared !== "object" ||
    Array.isArray(declared) ||
    Object.keys(infoRecord).sort().join(",") !== "files,logId,mode,origin,v" ||
    !/^[a-z0-9][a-z0-9-]{7,62}$/u.test(logId)
  )
    throw new Error("Invalid Audit manifest fields");
  const expectedNames = Object.keys(declared as Record<string, unknown>).sort();
  const actualNames = Object.keys(files)
    .filter((name) => name !== "manifest.json")
    .sort();
  if (expectedNames.join("\n") !== actualNames.join("\n"))
    throw new Error("Manifest file list mismatch");
  for (const name of expectedNames) {
    const file = files[name];
    const expected = (declared as Record<string, unknown>)[name];
    if (
      file === undefined ||
      typeof expected !== "string" ||
      encodeHex(sha256(file)) !== expected
    ) {
      throw new Error(`File hash mismatch: ${name}`);
    }
  }
  if (files["VERIFY.md"] === undefined || files["consistency.json"] === undefined) {
    throw new Error("Verification metadata is missing");
  }
  const eventNames = Object.keys(files)
    .filter((name) => /^events\/[0-9]{6}\.json$/u.test(name))
    .sort();
  const receiptNames = Object.keys(files)
    .filter((name) => /^receipts\/[0-9]{6}\.json$/u.test(name))
    .sort();
  if (
    receiptNames.length !== eventNames.length ||
    eventNames.some((name, index) => name !== `events/${String(index).padStart(6, "0")}.json`) ||
    receiptNames.some((name, index) => name !== `receipts/${String(index).padStart(6, "0")}.json`)
  ) {
    throw new Error("Event and receipt file sets differ");
  }
  const verifiedCheckpoints = new Map<string, { size: bigint; root: Uint8Array }>();
  let eventCount = 0;
  for (let chunkIndex = 0; chunkIndex < eventNames.length; chunkIndex += 1) {
    const filename = String(chunkIndex).padStart(6, "0");
    const records = readJson(`events/${filename}.json`);
    const receipts = readJson(`receipts/${filename}.json`);
    if (
      !Array.isArray(records) ||
      !Array.isArray(receipts) ||
      records.length === 0 ||
      records.length > 1000 ||
      records.length !== receipts.length
    ) {
      throw new Error("Invalid event or receipt chunk");
    }
    for (let index = 0; index < records.length; index += 1) {
      const receipt = receipts[index];
      const record = records[index];
      if (
        receipt === null ||
        typeof receipt !== "object" ||
        Array.isArray(receipt) ||
        record === null ||
        typeof record !== "object" ||
        Array.isArray(record)
      ) {
        throw new Error("Invalid event or receipt record");
      }
      const receiptRecord = receipt as Record<string, unknown>;
      const eventRecord = record as Record<string, unknown>;
      const entry = decodeEntry(decodeBase64(String(receiptRecord.entry)));
      let commitment: string;
      let timestamp: number;
      if (mode === "hosted" && eventRecord.erased === true) {
        if (
          typeof eventRecord.c !== "string" ||
          !/^[0-9a-f]{64}$/u.test(eventRecord.c) ||
          typeof eventRecord.t !== "number" ||
          !Number.isSafeInteger(eventRecord.t) ||
          eventRecord.t < 0
        ) {
          throw new Error("Erased event metadata is invalid");
        }
        commitment = eventRecord.c;
        timestamp = eventRecord.t;
      } else if (mode === "hosted") {
        if (
          eventRecord.event === null ||
          typeof eventRecord.event !== "object" ||
          Array.isArray(eventRecord.event) ||
          typeof eventRecord.salt !== "string" ||
          !/^[0-9a-f]{64}$/u.test(eventRecord.salt)
        ) {
          throw new Error("Hosted event payload is invalid");
        }
        const event = eventRecord.event as Record<string, unknown>;
        if (typeof event.ts !== "number" || !Number.isSafeInteger(event.ts) || event.ts < 0) {
          throw new Error("Hosted event timestamp is invalid");
        }
        commitment = entry.c;
        timestamp = event.ts;
        if (!verifyCommitment(event, decodeHex(eventRecord.salt), commitment)) {
          throw new Error("Hosted event commitment mismatch");
        }
      } else {
        if (
          typeof eventRecord.c !== "string" ||
          !/^[0-9a-f]{64}$/u.test(eventRecord.c) ||
          typeof eventRecord.t !== "number" ||
          !Number.isSafeInteger(eventRecord.t) ||
          eventRecord.t < 0
        ) {
          throw new Error("Commit event metadata is invalid");
        }
        commitment = eventRecord.c;
        timestamp = eventRecord.t;
      }
      if (
        typeof eventRecord.id !== "string" ||
        typeof receiptRecord.checkpoint !== "string" ||
        typeof receiptRecord.index !== "number" ||
        !Number.isSafeInteger(receiptRecord.index) ||
        entry.kind !== "audit.event" ||
        entry.c !== commitment ||
        entry.t !== Math.floor(timestamp / 1000)
      ) {
        throw new Error("Audit entry mismatch");
      }
      const result = verifyReceipt(receipt, [logKey], {
        expectedOrigin: origin,
        expectedCommitment: commitment
      });
      if (!result.ok) throw new Error(`Receipt verification failed: ${result.reason}`);
      const checkpoint = parseCheckpoint(receiptRecord.checkpoint);
      verifiedCheckpoints.set(`${checkpoint.size}:${encodeBase64(checkpoint.root)}`, {
        size: checkpoint.size,
        root: checkpoint.root
      });
      eventCount += 1;
    }
  }
  const consistency = readJson("consistency.json") as Record<string, unknown>;
  if (
    consistency === null ||
    typeof consistency !== "object" ||
    Array.isArray(consistency) ||
    consistency.fromSize !== 0 ||
    consistency.fromRoot !== encodeBase64(sha256(new Uint8Array()))
  ) {
    throw new Error("Invalid consistency metadata");
  }
  if (consistency.checkpoint !== null) {
    if (
      typeof consistency.checkpoint !== "string" ||
      !Array.isArray(consistency.proof) ||
      Object.keys(consistency).sort().join(",") !== "checkpoint,fromRoot,fromSize,paths,proof" ||
      !Array.isArray(consistency.paths)
    ) {
      throw new Error("Invalid consistency metadata");
    }
    const verified = verifyCheckpoint(consistency.checkpoint, [logKey]);
    if (verified.checkpoint.origin !== origin) throw new Error("Latest checkpoint origin mismatch");
    const proof = (consistency.proof as string[]).map(decodeBase64);
    const fromRoot = decodeBase64(String(consistency.fromRoot));
    if (
      !verifyConsistency(
        BigInt(String(consistency.fromSize)),
        verified.checkpoint.size,
        fromRoot,
        verified.checkpoint.root,
        proof
      )
    ) {
      throw new Error("Audit consistency proof mismatch");
    }
    const paths = consistency.paths;
    const pathCheckpoints = new Map<string, { size: bigint; root: Uint8Array }>();
    for (const item of paths) {
      const path = item as Record<string, unknown>;
      if (
        typeof path.size !== "number" ||
        !Number.isSafeInteger(path.size) ||
        typeof path.root !== "string" ||
        !Array.isArray(path.proof)
      ) {
        throw new Error("Invalid checkpoint consistency path");
      }
      const size = BigInt(String(path.size));
      const root = decodeBase64(String(path.root));
      const branch = (path.proof as string[]).map(decodeBase64);
      if (
        !verifyConsistency(size, verified.checkpoint.size, root, verified.checkpoint.root, branch)
      ) {
        throw new Error("Checkpoint consistency path mismatch");
      }
      pathCheckpoints.set(`${size}:${encodeBase64(root)}`, { size, root });
    }
    if (
      pathCheckpoints.size !== verifiedCheckpoints.size ||
      [...verifiedCheckpoints.keys()].some((key) => !pathCheckpoints.has(key))
    ) {
      throw new Error("Receipt checkpoint consistency paths are incomplete");
    }
  } else if (
    eventNames.length > 0 ||
    verifiedCheckpoints.size > 0 ||
    Object.keys(consistency).sort().join(",") !== "checkpoint,fromRoot,fromSize,paths" ||
    !Array.isArray(consistency.paths) ||
    consistency.paths.length !== 0
  ) {
    throw new Error("Invalid empty-export consistency metadata");
  }
  process.stdout.write(`OK audit events=${eventCount} origin=${origin}\n`);
}
