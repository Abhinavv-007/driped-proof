import { sha256 } from "@noble/hashes/sha2.js";
import { MAX_AUDIT_EXPORT_BYTES } from "@driped/audit";
import {
  decodeBase64,
  decodeHex,
  encodeEntry,
  encodeBase64,
  encodeHex,
  jcsBytes,
  leafHash,
  nodeHash,
  parseCheckpoint,
  verifyCheckpoint,
  verifyCommitment,
  verifyConsistency
} from "@driped/proof";
import { unzipSync } from "fflate";

const PROOF_HOST = "proof.abhnv.in";
export const MAX_AUDIT_BUNDLE_BYTES = MAX_AUDIT_EXPORT_BYTES;
const MAX_AUDIT_FILES = 200_000;
const MAX_CHECKPOINT_ENTRIES = 2_000_000;
const decoder = new TextDecoder("utf-8", { fatal: true });

function safeZip(bytes: Uint8Array): void {
  let eocd = -1;
  for (let index = Math.max(0, bytes.length - 65_557); index <= bytes.length - 22; index += 1) {
    if (
      bytes[index] === 0x50 &&
      bytes[index + 1] === 0x4b &&
      bytes[index + 2] === 0x05 &&
      bytes[index + 3] === 0x06
    ) {
      eocd = index;
    }
  }
  if (eocd < 0) throw new Error("Invalid ZIP archive");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const count = view.getUint16(eocd + 10, true);
  if (count < 1 || count > MAX_AUDIT_FILES) throw new Error("Audit bundle file count invalid");
  let offset = view.getUint32(eocd + 16, true);
  let expanded = 0;
  for (let index = 0; index < count; index += 1) {
    if (view.getUint32(offset, true) !== 0x02014b50) throw new Error("Invalid ZIP directory");
    if ((view.getUint16(offset + 8, true) & 1) !== 0) {
      throw new Error("Encrypted ZIP entries are not supported");
    }
    expanded += view.getUint32(offset + 24, true);
    if (expanded > MAX_AUDIT_BUNDLE_BYTES)
      throw new Error("Audit bundle expands beyond the size limit");
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    const name = decoder.decode(bytes.subarray(offset + 46, offset + 46 + nameLength));
    if (
      name.startsWith("/") ||
      name.includes("\\") ||
      name.split("/").some((part) => part === "" || part === "." || part === "..")
    ) {
      throw new Error("Unsafe ZIP path");
    }
    offset += 46 + nameLength + extraLength + commentLength;
  }
}

function object(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`Invalid ${label}`);
  }
  return value as Record<string, unknown>;
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

function appendLeaf(stack: Array<Uint8Array | undefined>, data: Uint8Array): void {
  let level = 0;
  let hash = leafHash(data);
  while (stack[level] !== undefined) {
    hash = nodeHash(stack[level] as Uint8Array, hash);
    stack[level] = undefined;
    level += 1;
  }
  stack[level] = hash;
}

function finishRoot(stack: readonly (Uint8Array | undefined)[]): Uint8Array {
  let root: Uint8Array | undefined;
  for (const part of stack) {
    if (part !== undefined) root = root === undefined ? part : nodeHash(part, root);
  }
  return root ?? sha256(new Uint8Array());
}

function jsonLines(bytes: Uint8Array, label: string): unknown[] {
  if (bytes.length === 0) return [];
  const text = decoder.decode(bytes);
  const lines = text.endsWith("\n") ? text.slice(0, -1).split("\n") : text.split("\n");
  if (lines.some((line) => line.length === 0)) throw new Error(`Invalid ${label} JSONL`);
  return lines.map((line) => {
    const value = JSON.parse(line) as unknown;
    if (decoder.decode(jcsBytes(value)) !== line) {
      throw new Error(`Noncanonical ${label} JSONL`);
    }
    return value;
  });
}

export function verifyAuditBundleBytes(
  data: Uint8Array,
  logKey: string
): {
  eventCount: number;
  erasedEventCount: number;
  checkpointSize: number;
} {
  if (data.length > MAX_AUDIT_BUNDLE_BYTES) throw new Error("Audit bundle exceeds the size limit");
  safeZip(data);
  const files = unzipSync(data);
  const readJson = (name: string): Record<string, unknown> => {
    const file = files[name];
    if (file === undefined) throw new Error(`Missing ${name}`);
    return object(JSON.parse(decoder.decode(file)) as unknown, name);
  };
  const manifest = readJson("manifest.json");
  const manifestKeys = [
    "checkpoint",
    "checkpointRoot",
    "checkpointSize",
    "consistency",
    "files",
    "format",
    "from",
    "logId",
    "mode",
    "origin",
    "to",
    "verifierKey"
  ];
  const from = manifest.from;
  const to = manifest.to;
  if (
    !exactKeys(manifest, manifestKeys) ||
    manifest.format !== "driped-audit-export-v2" ||
    typeof manifest.logId !== "string" ||
    !/^[a-z0-9][a-z0-9-]{7,62}$/u.test(manifest.logId) ||
    manifest.origin !== `${PROOF_HOST}/audit/${manifest.logId}` ||
    !["hosted", "commit"].includes(String(manifest.mode)) ||
    typeof manifest.checkpoint !== "string" ||
    manifest.verifierKey !== logKey ||
    typeof manifest.checkpointSize !== "number" ||
    !Number.isSafeInteger(manifest.checkpointSize) ||
    manifest.checkpointSize < 0 ||
    manifest.checkpointSize > MAX_CHECKPOINT_ENTRIES ||
    typeof manifest.checkpointRoot !== "string" ||
    !(from === null || (typeof from === "number" && Number.isSafeInteger(from) && from >= 0)) ||
    !(to === null || (typeof to === "number" && Number.isSafeInteger(to) && to >= 0)) ||
    (typeof from === "number" && typeof to === "number" && from > to)
  ) {
    throw new Error("Invalid Audit manifest fields");
  }
  const checkpoint = parseCheckpoint(manifest.checkpoint);
  const verified = verifyCheckpoint(manifest.checkpoint, [logKey]);
  if (
    verified.verifiedKeys.length === 0 ||
    checkpoint.origin !== manifest.origin ||
    checkpoint.size !== BigInt(manifest.checkpointSize) ||
    encodeBase64(checkpoint.root) !== manifest.checkpointRoot
  ) {
    throw new Error("Audit checkpoint mismatch");
  }
  const declared = object(manifest.files, "file hashes");
  const expectedNames = Object.keys(declared).sort();
  const actualNames = Object.keys(files)
    .filter((name) => name !== "manifest.json")
    .sort();
  if (
    expectedNames.some(
      (name) =>
        name !== "VERIFY.md" &&
        name !== "entries.jsonl" &&
        !/^parts\/part-[0-9]+\.jsonl$/u.test(name)
    )
  ) {
    throw new Error("Manifest contains an unsupported file path");
  }
  if (expectedNames.join("\n") !== actualNames.join("\n")) {
    throw new Error("Manifest file list mismatch");
  }
  for (const name of expectedNames) {
    const file = files[name];
    const expected = declared[name];
    if (
      file === undefined ||
      typeof expected !== "string" ||
      !/^[0-9a-f]{64}$/u.test(expected) ||
      encodeHex(sha256(file)) !== expected
    ) {
      throw new Error(`File hash mismatch: ${name}`);
    }
  }
  if (files["VERIFY.md"] === undefined || files["entries.jsonl"] === undefined) {
    throw new Error("Verification files are missing");
  }

  const partNames = Object.keys(files)
    .filter((name) => /^parts\/part-[0-9]+\.jsonl$/u.test(name))
    .sort((left, right) => {
      const a = Number(left.match(/[0-9]+/u)?.[0] ?? -1);
      const b = Number(right.match(/[0-9]+/u)?.[0] ?? -1);
      return a - b;
    });
  if (partNames.some((name, index) => name !== `parts/part-${index}.jsonl`)) {
    throw new Error("Invalid export part sequence");
  }
  const eventRecords: Array<Record<string, unknown>> = [];
  const eventIndexes = new Set<number>();
  let previousEventIndex = -1;
  for (const name of partNames) {
    const bytes = files[name];
    if (bytes === undefined) throw new Error("Missing export part");
    const records = jsonLines(bytes, "event part");
    if (records.length > 400) throw new Error("Export part exceeds its event limit");
    for (const value of records) {
      const record = object(value, "export event");
      const hosted = manifest.mode === "hosted";
      const erased = hosted && exactKeys(record, ["erased", "index"]) && record.erased === true;
      if (
        (!exactKeys(record, hosted ? ["event", "index", "salt"] : ["index"]) && !erased) ||
        typeof record.index !== "number" ||
        !Number.isSafeInteger(record.index) ||
        record.index <= previousEventIndex ||
        record.index < 0 ||
        record.index >= manifest.checkpointSize
      ) {
        throw new Error("Invalid export event index or shape");
      }
      previousEventIndex = record.index;
      eventIndexes.add(record.index);
      eventRecords.push(record);
    }
  }
  if (eventRecords.length > 100_000) throw new Error("Audit event count exceeds its limit");

  const commitmentAt = new Map<number, string>();
  const entryBytes = files["entries.jsonl"];
  if (entryBytes === undefined) throw new Error("Missing entries");
  const entryRecords = jsonLines(entryBytes, "entries");
  if (entryRecords.length !== manifest.checkpointSize)
    throw new Error("Checkpoint entry count mismatch");
  const stack: Array<Uint8Array | undefined> = [];
  const fromSeconds = typeof from === "number" ? Math.floor(from / 1000) : 0;
  const toSeconds = typeof to === "number" ? Math.floor(to / 1000) : Number.MAX_SAFE_INTEGER;
  let erasedEventCount = 0;
  for (let index = 0; index < entryRecords.length; index += 1) {
    const entry = object(entryRecords[index], "checkpoint entry");
    if (
      !exactKeys(entry, ["c", "index", "t"]) ||
      entry.index !== index ||
      typeof entry.t !== "number" ||
      !Number.isSafeInteger(entry.t) ||
      entry.t < 0 ||
      typeof entry.c !== "string" ||
      !/^[0-9a-f]{64}$/u.test(entry.c)
    ) {
      throw new Error("Invalid checkpoint entry line");
    }
    const inRange = entry.t >= fromSeconds && entry.t <= toSeconds;
    if (inRange !== eventIndexes.has(index)) {
      throw new Error("Export events do not cover the requested range");
    }
    if (eventIndexes.has(index)) commitmentAt.set(index, entry.c);
    appendLeaf(stack, encodeEntry({ v: 1, kind: "audit.event", t: entry.t, c: entry.c }));
  }
  if (encodeBase64(finishRoot(stack)) !== manifest.checkpointRoot) {
    throw new Error("Entries do not match the checkpoint root");
  }

  const consistency = object(manifest.consistency, "consistency metadata");
  if (
    !exactKeys(consistency, ["fromSize", "proof"]) ||
    consistency.fromSize !== 0 ||
    !Array.isArray(consistency.proof)
  ) {
    throw new Error("Invalid consistency metadata");
  }
  const consistencyProof = consistency.proof.map((item) => {
    if (typeof item !== "string") throw new Error("Invalid consistency proof");
    return decodeBase64(item);
  });
  if (
    !verifyConsistency(
      0n,
      checkpoint.size,
      sha256(new Uint8Array()),
      checkpoint.root,
      consistencyProof
    )
  ) {
    throw new Error("Audit consistency proof mismatch");
  }
  for (const record of eventRecords) {
    const commitment = commitmentAt.get(record.index as number);
    if (commitment === undefined) throw new Error("Export event has no checkpoint entry");
    if (manifest.mode === "hosted") {
      if (record.erased === true) {
        erasedEventCount += 1;
        continue;
      }
      const event = object(record.event, "hosted event");
      if (
        typeof event.ts !== "number" ||
        !Number.isSafeInteger(event.ts) ||
        event.ts < 0 ||
        typeof record.salt !== "string" ||
        !/^[0-9a-f]{64}$/u.test(record.salt) ||
        !verifyCommitment(event, decodeHex(record.salt), commitment)
      ) {
        throw new Error("Hosted event commitment mismatch");
      }
      const entry = object(entryRecords[record.index as number], "checkpoint entry");
      if (entry.t !== Math.floor(event.ts / 1000))
        throw new Error("Hosted event timestamp mismatch");
    }
  }
  return {
    eventCount: eventRecords.length,
    erasedEventCount,
    checkpointSize: manifest.checkpointSize
  };
}
