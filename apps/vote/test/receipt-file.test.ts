import { describe, expect, it } from "vitest";
import type { Receipt } from "../src/model";
import {
  LEGACY_RECEIPT_TRACKER_MESSAGE,
  MAX_RECEIPT_FILE_BYTES,
  parseReceiptFile,
  RECEIPT_FILE_TOO_LARGE_MESSAGE
} from "../src/receipt-file";

const election = "garden-vote-2026";
const tracker = Array.from({ length: 13 }, () => "ABCD").join(" ");
const receipt: Receipt = {
  v: 1,
  origin: `proof.abhnv.in/ballot/${election}`,
  index: 5,
  entry: "encoded-entry",
  checkpoint: "signed-checkpoint",
  proof: ["encoded-hash"]
};
const receiptFile = { v: 1, election, tracker, receipt };

describe("receipt files", () => {
  it("parses the tracker-bearing receipt format", () => {
    expect(parseReceiptFile(JSON.stringify(receiptFile), election)).toEqual({
      tracker,
      receipt
    });
  });

  it("rejects a receipt for another election with a specific message", () => {
    expect(() =>
      parseReceiptFile(JSON.stringify({ ...receiptFile, election: "other" }), election)
    ).toThrow("This receipt is for a different election");
  });

  it("rejects trackers outside the grouped Base32 format", () => {
    expect(() =>
      parseReceiptFile(JSON.stringify({ ...receiptFile, tracker: "a".repeat(64) }), election)
    ).toThrow("The tracker in this receipt file is invalid.");
  });

  it("reports malformed JSON without throwing to the caller", () => {
    expect(() => parseReceiptFile("{", election)).toThrow("This receipt file is not valid JSON.");
  });

  it("rejects files larger than 64 KB", () => {
    expect(() =>
      parseReceiptFile(
        `${JSON.stringify(receiptFile)}${" ".repeat(MAX_RECEIPT_FILE_BYTES)}`,
        election
      )
    ).toThrow(RECEIPT_FILE_TOO_LARGE_MESSAGE);
  });

  it("explains that a legacy receipt-only file has no tracker", () => {
    expect(() => parseReceiptFile(JSON.stringify(receipt), election)).toThrow(
      LEGACY_RECEIPT_TRACKER_MESSAGE
    );
  });
});
