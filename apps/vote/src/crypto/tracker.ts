import { ballotTracker } from "@driped/ballot-crypto";
import type { Ballot } from "@driped/ballot-crypto";
import { sha256 } from "@noble/hashes/sha2.js";
import { encodeHex, jcsBytes, verifyReceipt } from "@driped/proof";

interface TrackerReceiptInput {
  tracker: string;
  ballot: unknown;
  receipt: unknown;
  verifierKey: string;
  origin: string;
  minCosigners: number;
  expectedIndex: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function verifyTrackerReceipt(input: TrackerReceiptInput): {
  ok: boolean;
  reason?: string;
} {
  if (
    !isRecord(input.ballot) ||
    !isRecord(input.receipt) ||
    input.receipt.index !== input.expectedIndex
  ) {
    return { ok: false, reason: "receipt_entry_mismatch" };
  }

  try {
    if (ballotTracker(input.ballot as unknown as Ballot) !== input.tracker) {
      return { ok: false, reason: "tracker_mismatch" };
    }
    const expectedCommitment = encodeHex(sha256(jcsBytes(input.ballot)));
    const verified = verifyReceipt(input.receipt, [input.verifierKey], {
      expectedOrigin: input.origin,
      expectedCommitment,
      minCosigners: input.minCosigners
    });
    if (!verified.ok) return verified;
    if (verified.entry.kind !== "ballot.cast") {
      return { ok: false, reason: "receipt_not_ballot_cast" };
    }
    return { ok: true };
  } catch {
    return { ok: false, reason: "tracker_verification_failed" };
  }
}
