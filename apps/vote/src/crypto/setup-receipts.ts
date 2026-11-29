import { sha256 } from "@noble/hashes/sha2.js";
import { encodeHex, jcsBytes, verifyReceipt } from "@driped/proof";
import type { BallotManifest } from "@driped/ballot-crypto";

interface SetupReceiptInput {
  manifest: BallotManifest;
  commits: unknown[];
  setupReceipts: unknown[];
  verifierKey: string;
  origin: string;
  minCosigners: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function verifySetupReceipts(input: SetupReceiptInput): void {
  const trustees = input.manifest.trustees.n;
  if (
    !Array.isArray(input.commits) ||
    input.commits.length !== trustees ||
    !Array.isArray(input.setupReceipts) ||
    input.setupReceipts.length !== trustees + 1
  ) {
    throw new Error("The published election setup receipts are incomplete.");
  }

  for (let index = 0; index <= trustees; index += 1) {
    const receipt = input.setupReceipts[index];
    if (!isRecord(receipt) || receipt.index !== index) {
      throw new Error(`Setup receipt ${index} has an unexpected log index.`);
    }
    const body = index === 0 ? input.manifest : input.commits[index - 1];
    const kind = index === 0 ? "ballot.manifest" : "ballot.trustee-commit";
    try {
      const verified = verifyReceipt(receipt, [input.verifierKey], {
        expectedOrigin: input.origin,
        expectedCommitment: encodeHex(sha256(jcsBytes(body))),
        minCosigners: input.minCosigners
      });
      if (verified.ok && verified.entry.kind === kind) continue;
    } catch {
      throw new Error(`Setup receipt ${index} did not verify as ${kind}.`);
    }
    throw new Error(`Setup receipt ${index} did not verify as ${kind}.`);
  }
}
