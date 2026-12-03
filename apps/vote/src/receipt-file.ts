import type { Receipt } from "./model";

export const MAX_RECEIPT_FILE_BYTES = 64 * 1024;
export const RECEIPT_FILE_TOO_LARGE_MESSAGE = "This receipt file is larger than the 64 KB limit.";
export const LEGACY_RECEIPT_TRACKER_MESSAGE =
  "This older receipt file has no tracker. Paste the tracker shown after you voted.";

const TRACKER_PATTERN = /^[A-Z2-7]{4}(?: [A-Z2-7]{4}){12}$/u;
const RECEIPT_FILE_KEYS = ["election", "receipt", "tracker", "v"];
const RECEIPT_KEYS = ["checkpoint", "entry", "index", "origin", "proof", "v"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

function isReceipt(value: unknown): value is Receipt {
  return (
    isRecord(value) &&
    hasExactKeys(value, RECEIPT_KEYS) &&
    value.v === 1 &&
    typeof value.origin === "string" &&
    Number.isSafeInteger(value.index) &&
    typeof value.entry === "string" &&
    typeof value.checkpoint === "string" &&
    Array.isArray(value.proof) &&
    value.proof.every((item) => typeof item === "string")
  );
}

export function parseReceiptFile(
  contents: string,
  electionId: string
): { tracker: string; receipt: Receipt } {
  if (new TextEncoder().encode(contents).byteLength > MAX_RECEIPT_FILE_BYTES) {
    throw new Error(RECEIPT_FILE_TOO_LARGE_MESSAGE);
  }

  let value: unknown;
  try {
    value = JSON.parse(contents) as unknown;
  } catch {
    throw new Error("This receipt file is not valid JSON.");
  }

  if (isReceipt(value)) throw new Error(LEGACY_RECEIPT_TRACKER_MESSAGE);
  if (!isRecord(value) || value.v !== 1) {
    throw new Error("This receipt file version is not supported.");
  }
  if (value.election !== electionId) {
    throw new Error("This receipt is for a different election");
  }
  if (!hasExactKeys(value, RECEIPT_FILE_KEYS)) {
    throw new Error("This receipt file has an unexpected format.");
  }
  if (typeof value.tracker !== "string" || !TRACKER_PATTERN.test(value.tracker)) {
    throw new Error("The tracker in this receipt file is invalid.");
  }
  if (!isReceipt(value.receipt)) {
    throw new Error("This receipt file does not contain a valid receipt.");
  }

  return { tracker: value.tracker, receipt: value.receipt };
}
