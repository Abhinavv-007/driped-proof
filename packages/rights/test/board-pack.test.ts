import {
  encodeBase64,
  formatCheckpoint,
  jcs,
  leafHash,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { unzipSync, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { buildBoardPack, messageCommitment, rightsEntry, verifyBoardPack } from "../src/index.js";

const seed = new Uint8Array(32).fill(42);
const verifierKey = verifierKeyForSeed("proof.driped.in/rights", seed);

function fixture() {
  const raw = new TextEncoder().encode("From: user@example.test\r\n\r\nRights request.\r\n");
  const salt = new Uint8Array(32).fill(17);
  const entry = rightsEntry("rights.sent", 1_800_000_000, messageCommitment(raw, salt));
  const checkpoint = signNote(
    formatCheckpoint({
      origin: "proof.driped.in/rights",
      size: 1n,
      root: leafHash(entry),
      extensions: []
    }),
    "proof.driped.in/rights",
    seed
  );
  return {
    raw,
    salt,
    receipt: {
      v: 1 as const,
      origin: "proof.driped.in/rights",
      index: 0,
      entry: encodeBase64(entry),
      checkpoint,
      proof: []
    }
  };
}

function updateManifest(files: Record<string, Uint8Array>): void {
  const manifest = {
    v: 1,
    files: Object.fromEntries(
      Object.keys(files)
        .filter((path) => path !== "manifest.json")
        .sort()
        .map((path) => [
          path,
          Array.from(sha256(files[path] ?? new Uint8Array()), (byte) =>
            byte.toString(16).padStart(2, "0")
          ).join("")
        ])
    )
  };
  files["manifest.json"] = new TextEncoder().encode(jcs(manifest));
}

describe("rights Board packs", () => {
  it("builds a hashed archive and verifies each receipt against the pinned log key", () => {
    const message = fixture();
    const pack = buildBoardPack({
      request: { id: "request-1", type: "access" },
      timeline: [{ event: "sent", at: 1_800_000_000 }],
      messages: [{ name: "Initial request", ...message }],
      verifierKey
    });
    const result = verifyBoardPack(pack, verifierKey);
    expect(result.ok).toBe(true);
    expect(result.messages).toEqual([
      {
        name: "Initial request",
        path: "messages/01-rights.sent.eml",
        kind: "rights.sent",
        ok: true
      }
    ]);
    expect(Object.keys(unzipSync(pack)).sort()).toEqual([
      "VERIFY.md",
      "manifest.json",
      "messages/01-rights.sent.eml",
      "receipts/01.json",
      "timeline.json"
    ]);
  });

  it("rejects altered message bytes and altered receipt salts", () => {
    const message = fixture();
    const pack = buildBoardPack({
      request: { id: "request-1" },
      timeline: [],
      messages: [{ name: "Initial request", ...message }],
      verifierKey
    });

    const changedMessage = unzipSync(pack);
    changedMessage["messages/01-rights.sent.eml"] = new TextEncoder().encode("tampered");
    expect(verifyBoardPack(zipSync(changedMessage), verifierKey).reason).toBe("file_hash_mismatch");

    const changedSalt = unzipSync(pack);
    const receipt = JSON.parse(new TextDecoder().decode(changedSalt["receipts/01.json"])) as {
      salt: string;
    };
    receipt.salt = "00".repeat(32);
    changedSalt["receipts/01.json"] = new TextEncoder().encode(
      jcs({
        checkpoint: message.receipt.checkpoint,
        receipt: message.receipt,
        salt: receipt.salt
      })
    );
    updateManifest(changedSalt);
    expect(verifyBoardPack(zipSync(changedSalt), verifierKey).messages[0]?.ok).toBe(false);
  });

  it("rejects fractional numeric metadata", () => {
    const message = fixture();
    expect(() =>
      buildBoardPack({
        request: { id: "request-1", openedAt: 1.5 },
        timeline: [],
        messages: [{ name: "Initial request", ...message }],
        verifierKey
      })
    ).toThrow("Board-pack numeric metadata must be integers");
    expect(() =>
      buildBoardPack({
        request: { id: "request-1" },
        timeline: [{ event: "sent", at: 1_800_000_000.5 }],
        messages: [{ name: "Initial request", ...message }],
        verifierKey
      })
    ).toThrow("Board-pack numeric metadata must be integers");
  });
});
