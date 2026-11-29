import { decodeHex, encodeHex, jcs } from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { unzipSync, zipSync } from "fflate";
import { RightsError } from "./errors.js";
import {
  RIGHTS_ENTRY_KINDS,
  RIGHTS_ORIGIN,
  verifyRightsReceipt,
  type RightsEntryKind
} from "./receipts.js";
import type { Receipt } from "@driped/proof";

const MAX_ARCHIVE_BYTES = 50 * 1024 * 1024;
const MAX_FILES = 2_000;
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export interface BoardPackMessage {
  name: string;
  raw: Uint8Array;
  salt: Uint8Array;
  receipt: Receipt;
}

export interface BuildBoardPackInput {
  request: unknown;
  timeline: unknown;
  messages: readonly BoardPackMessage[];
  verifierKey: string;
}

export interface BoardPackFileResult {
  path: string;
  ok: boolean;
  reason?: string;
}

export interface BoardPackMessageResult {
  name: string;
  path: string;
  kind?: string;
  ok: boolean;
  reason?: string;
}

export interface BoardPackVerification {
  ok: boolean;
  files: BoardPackFileResult[];
  messages: BoardPackMessageResult[];
  reason?: string;
}

interface TimelineMessage {
  name: string;
  message: string;
  receipt: string;
  kind: RightsEntryKind;
  t: number;
}

function hash(bytes: Uint8Array): string {
  return encodeHex(sha256(bytes));
}

function jsonBytes(value: unknown): Uint8Array {
  assertIntegerMetadata(value);
  try {
    return encoder.encode(jcs(value));
  } catch {
    throw new RightsError("Board-pack metadata must be canonical JSON", "BOARD_PACK_JSON_INVALID");
  }
}

function assertIntegerMetadata(value: unknown): void {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new RightsError(
        "Board-pack numeric metadata must be integers",
        "BOARD_PACK_NUMBER_INVALID"
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) assertIntegerMetadata(item);
  } else if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) assertIntegerMetadata(item);
  }
}

function cleanName(name: string): string {
  const safe = name
    .replace(/[\p{Cc}]/gu, "")
    .slice(0, 200)
    .trim();
  if (safe === "") throw new RightsError("Message name is required", "BOARD_PACK_MESSAGE_INVALID");
  return safe;
}

function receiptJson(message: BoardPackMessage): Uint8Array {
  return jsonBytes({
    salt: encodeHex(message.salt),
    receipt: message.receipt,
    checkpoint: message.receipt.checkpoint
  });
}

function validateReceipt(
  message: BoardPackMessage,
  verifierKey: string
): { kind: RightsEntryKind; t: number } {
  const result = verifyRightsReceipt(message.raw, message.salt, message.receipt, verifierKey);
  if (!result.ok) throw new RightsError(result.reason, "BOARD_PACK_RECEIPT_INVALID");
  if (!(RIGHTS_ENTRY_KINDS as readonly string[]).includes(result.entry.kind)) {
    throw new RightsError("Receipt has an unsupported rights kind", "BOARD_PACK_RECEIPT_INVALID");
  }
  return { kind: result.entry.kind as RightsEntryKind, t: result.entry.t };
}

const VERIFY_GUIDE = `Driped Rights Board pack

This archive contains the request timeline, original .eml messages, inclusion
receipts, and SHA-256 file hashes. It does not contain a message body in the
transparency log; each receipt commits only to the message bytes and its salt.

Verify the archive with the independent Python verifier and the trusted Proof
Core log key:

  driped-verify rights board-pack.zip --log-key <vkey>

The verifier checks the archive manifest, each message commitment, the exact
rights entry, its inclusion proof, and the signed checkpoint for
proof.driped.in/rights. Obtain the log key from an independently trusted
source before relying on the result.
`;

export function buildBoardPack(input: BuildBoardPackInput): Uint8Array {
  if (input.messages.length === 0) {
    throw new RightsError(
      "A Board pack needs at least one message",
      "BOARD_PACK_MESSAGES_REQUIRED"
    );
  }
  const files: Record<string, Uint8Array> = {};
  const timelineMessages: TimelineMessage[] = [];
  for (const [index, message] of input.messages.entries()) {
    if (
      !(message.raw instanceof Uint8Array) ||
      !(message.salt instanceof Uint8Array) ||
      message.salt.length !== 32
    ) {
      throw new RightsError("Message bytes or salt are invalid", "BOARD_PACK_MESSAGE_INVALID");
    }
    const { kind, t } = validateReceipt(message, input.verifierKey);
    const prefix = String(index + 1).padStart(2, "0");
    const messagePath = `messages/${prefix}-${kind}.eml`;
    const receiptPath = `receipts/${prefix}.json`;
    files[messagePath] = message.raw.slice();
    files[receiptPath] = receiptJson(message);
    timelineMessages.push({
      name: cleanName(message.name),
      message: messagePath,
      receipt: receiptPath,
      kind,
      t
    });
  }
  files["timeline.json"] = jsonBytes({
    v: 1,
    request: input.request,
    timeline: input.timeline,
    messages: timelineMessages
  });
  files["VERIFY.md"] = encoder.encode(VERIFY_GUIDE);
  const hashes = Object.fromEntries(
    Object.keys(files)
      .sort()
      .map((path) => [path, hash(files[path] ?? new Uint8Array())])
  );
  files["manifest.json"] = jsonBytes({ v: 1, files: hashes });
  return zipSync(files, { level: 6 });
}

function readZipPaths(bytes: Uint8Array): Array<{ path: string; size: number }> {
  let end = -1;
  const lowerBound = Math.max(0, bytes.length - 65_557);
  for (let index = bytes.length - 22; index >= lowerBound; index -= 1) {
    if (
      bytes[index] === 0x50 &&
      bytes[index + 1] === 0x4b &&
      bytes[index + 2] === 0x05 &&
      bytes[index + 3] === 0x06
    ) {
      end = index;
      break;
    }
  }
  if (end < 0 || end + 22 > bytes.length) throw new Error("ZIP end record is missing");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const disk = view.getUint16(end + 4, true);
  const centralDisk = view.getUint16(end + 6, true);
  const entriesOnDisk = view.getUint16(end + 8, true);
  const entryCount = view.getUint16(end + 10, true);
  const centralSize = view.getUint32(end + 12, true);
  const commentLength = view.getUint16(end + 20, true);
  let cursor = view.getUint32(end + 16, true);
  if (disk !== 0 || centralDisk !== 0 || entriesOnDisk !== entryCount || entryCount > MAX_FILES) {
    throw new Error("Unsupported ZIP layout");
  }
  if (
    end + 22 + commentLength !== bytes.length ||
    entryCount === 0xffff ||
    centralSize === 0xffffffff ||
    cursor === 0xffffffff ||
    cursor + centralSize > end
  ) {
    throw new Error("ZIP64 archives are not supported");
  }
  const results: Array<{ path: string; size: number }> = [];
  const seen = new Set<string>();
  let totalSize = 0;
  for (let index = 0; index < entryCount; index += 1) {
    if (cursor + 46 > bytes.length || view.getUint32(cursor, true) !== 0x02014b50) {
      throw new Error("Invalid ZIP central directory");
    }
    const flags = view.getUint16(cursor + 8, true);
    const compression = view.getUint16(cursor + 10, true);
    const compressed = view.getUint32(cursor + 20, true);
    const size = view.getUint32(cursor + 24, true);
    const nameLength = view.getUint16(cursor + 28, true);
    const extraLength = view.getUint16(cursor + 30, true);
    const commentLength = view.getUint16(cursor + 32, true);
    const nameStart = cursor + 46;
    const nameEnd = nameStart + nameLength;
    if (
      nameEnd + extraLength + commentLength > bytes.length ||
      (flags & 1) !== 0 ||
      (compression !== 0 && compression !== 8) ||
      compressed === 0xffffffff ||
      size === 0xffffffff ||
      size > MAX_FILE_BYTES
    ) {
      throw new Error("Invalid ZIP entry");
    }
    const path = decoder.decode(bytes.slice(nameStart, nameEnd));
    if (
      path.startsWith("/") ||
      path.includes("\\") ||
      path.split("/").some((part) => part === "" || part === "." || part === "..") ||
      !(
        path === "VERIFY.md" ||
        path === "timeline.json" ||
        path === "manifest.json" ||
        /^messages\/[0-9]{2,}-rights\.(?:sent|reply|grievance|form|closed)\.eml$/u.test(path) ||
        /^receipts\/[0-9]{2,}\.json$/u.test(path)
      ) ||
      seen.has(path)
    ) {
      throw new Error("Unsafe or duplicate ZIP path");
    }
    seen.add(path);
    totalSize += size;
    if (totalSize > MAX_ARCHIVE_BYTES) throw new Error("ZIP expands beyond the allowed size");
    results.push({ path, size });
    cursor = nameEnd + extraLength + commentLength;
  }
  if (cursor !== view.getUint32(end + 16, true) + centralSize) {
    throw new Error("ZIP central-directory size mismatch");
  }
  return results;
}

function strictJson(bytes: Uint8Array): unknown {
  const text = decoder.decode(bytes);
  const value: unknown = JSON.parse(text);
  if (jcs(value) !== text) throw new Error("JSON is not canonical");
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

function failed(reason: string): BoardPackVerification {
  return { ok: false, files: [], messages: [], reason };
}

export function verifyBoardPack(zipBytes: Uint8Array, verifierKey: string): BoardPackVerification {
  try {
    if (!(zipBytes instanceof Uint8Array) || zipBytes.length > MAX_ARCHIVE_BYTES) {
      return failed("archive_size_invalid");
    }
    const directory = readZipPaths(zipBytes);
    const files = unzipSync(zipBytes);
    const paths = directory.map(({ path }) => path).sort();
    const manifestBytes = files["manifest.json"];
    if (manifestBytes === undefined) return failed("manifest_missing");
    const manifest = strictJson(manifestBytes);
    if (
      !isRecord(manifest) ||
      !exactKeys(manifest, ["v", "files"]) ||
      manifest.v !== 1 ||
      !isRecord(manifest.files)
    ) {
      return failed("manifest_invalid");
    }
    const listedPaths = Object.keys(manifest.files).sort();
    const actualPaths = paths.filter((path) => path !== "manifest.json");
    if (listedPaths.join("\n") !== actualPaths.join("\n"))
      return failed("manifest_file_set_mismatch");
    const fileResults: BoardPackFileResult[] = [];
    for (const path of listedPaths) {
      const bytes = files[path];
      const expected = manifest.files[path];
      if (
        !(bytes instanceof Uint8Array) ||
        typeof expected !== "string" ||
        !/^[0-9a-f]{64}$/u.test(expected)
      ) {
        fileResults.push({ path, ok: false, reason: "manifest_entry_invalid" });
      } else if (hash(bytes) !== expected) {
        fileResults.push({ path, ok: false, reason: "file_hash_mismatch" });
      } else {
        fileResults.push({ path, ok: true });
      }
    }
    if (fileResults.some((item) => !item.ok)) {
      return { ok: false, files: fileResults, messages: [], reason: "file_hash_mismatch" };
    }
    const timelineBytes = files["timeline.json"];
    if (timelineBytes === undefined) return failed("timeline_missing");
    const timeline = strictJson(timelineBytes);
    if (
      !isRecord(timeline) ||
      !exactKeys(timeline, ["v", "request", "timeline", "messages"]) ||
      timeline.v !== 1 ||
      !Array.isArray(timeline.messages)
    ) {
      return failed("timeline_invalid");
    }
    const messageResults: BoardPackMessageResult[] = [];
    const referencedPaths = new Set<string>(["timeline.json", "VERIFY.md", "manifest.json"]);
    for (const item of timeline.messages) {
      if (
        !isRecord(item) ||
        !exactKeys(item, ["name", "message", "receipt", "kind", "t"]) ||
        typeof item.name !== "string" ||
        typeof item.message !== "string" ||
        typeof item.receipt !== "string" ||
        typeof item.kind !== "string" ||
        !Number.isSafeInteger(item.t)
      ) {
        messageResults.push({
          name: "invalid",
          path: "",
          ok: false,
          reason: "timeline_message_invalid"
        });
        continue;
      }
      const messageName =
        /^messages\/([0-9]{2,})-rights\.(sent|reply|grievance|form|closed)\.eml$/u.exec(
          item.message
        );
      const receiptName = /^receipts\/([0-9]{2,})\.json$/u.exec(item.receipt);
      if (
        messageName === null ||
        receiptName === null ||
        messageName[1] !== receiptName[1] ||
        `rights.${messageName[2]}` !== item.kind
      ) {
        messageResults.push({
          name: item.name,
          path: item.message,
          kind: item.kind,
          ok: false,
          reason: "message_path_invalid"
        });
        continue;
      }
      referencedPaths.add(item.message);
      referencedPaths.add(item.receipt);
      const messageBytes = files[item.message];
      const receiptBytes = files[item.receipt];
      if (messageBytes === undefined || receiptBytes === undefined) {
        messageResults.push({
          name: item.name,
          path: item.message,
          kind: item.kind,
          ok: false,
          reason: "message_or_receipt_missing"
        });
        continue;
      }
      const record = strictJson(receiptBytes);
      if (
        !isRecord(record) ||
        !exactKeys(record, ["salt", "receipt", "checkpoint"]) ||
        typeof record.salt !== "string" ||
        !/^[0-9a-f]{64}$/u.test(record.salt) ||
        typeof record.checkpoint !== "string" ||
        !isRecord(record.receipt) ||
        record.receipt.checkpoint !== record.checkpoint
      ) {
        messageResults.push({
          name: item.name,
          path: item.message,
          kind: item.kind,
          ok: false,
          reason: "receipt_file_invalid"
        });
        continue;
      }
      const receipt = record.receipt as unknown as Receipt;
      const verification = verifyRightsReceipt(
        messageBytes,
        decodeHex(record.salt),
        receipt,
        verifierKey
      );
      if (
        verification.ok &&
        verification.entry.kind === item.kind &&
        verification.entry.t === item.t &&
        receipt.origin === RIGHTS_ORIGIN
      ) {
        messageResults.push({ name: item.name, path: item.message, kind: item.kind, ok: true });
      } else {
        messageResults.push({
          name: item.name,
          path: item.message,
          kind: item.kind,
          ok: false,
          reason: verification.ok ? "receipt_metadata_mismatch" : verification.reason
        });
      }
    }
    if (paths.some((path) => !referencedPaths.has(path))) {
      return {
        ok: false,
        files: fileResults,
        messages: messageResults,
        reason: "unreferenced_file"
      };
    }
    return {
      ok: messageResults.length > 0 && messageResults.every((item) => item.ok),
      files: fileResults,
      messages: messageResults
    };
  } catch (error) {
    return failed(error instanceof Error ? error.message : "board_pack_invalid");
  }
}
