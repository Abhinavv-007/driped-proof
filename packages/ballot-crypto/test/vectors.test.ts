import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyElectionBundle } from "../src/verify.js";
import { decodeScalarHex, encodeElementHex, multiplyBase } from "../src/group.js";
import type { ElectionBundle, VerifyElectionOptions } from "../src/verify.js";

interface BallotVectorFile {
  logKey: string;
  valid: ElectionBundle;
  mutations: Array<{ name: string; bundle: ElectionBundle; expected: string }>;
  ristrettoMultiplications: Array<{ scalar: string; element: string }>;
}

const vectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../../spec/vectors/ballot.json"), "utf8")
) as BallotVectorFile;
const opts: VerifyElectionOptions = { logKey: vectors.logKey, now: 1_800_000_000 };

describe("shared ballot vectors", () => {
  it("accepts the valid election bundle", () => {
    const result = verifyElectionBundle(vectors.valid, opts);
    expect(result).toMatchObject({
      ok: true,
      errors: [],
      totals: expect.any(Object)
    });
    const resultBody = vectors.valid.entries.at(-1)?.body as
      { totals: Record<string, Record<string, number>> } | undefined;
    expect(result.totals).toEqual(resultBody?.totals);
  });

  it.each(vectors.mutations)("$name returns $expected", ({ bundle, expected }) => {
    const result = verifyElectionBundle(bundle, opts);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual([expected]);
    expect(result.totals).toBeNull();
  });

  it("rejects a body at the 64 KiB limit", () => {
    const oversized = structuredClone(vectors.valid);
    oversized.entries[0]!.body = "x".repeat(65_536);
    expect(verifyElectionBundle(oversized, opts).errors).toEqual(["BODY_COMMITMENT"]);
  });

  it("matches 200 fixed-base Ristretto multiplication vectors", () => {
    expect(vectors.ristrettoMultiplications).toHaveLength(200);
    for (const vector of vectors.ristrettoMultiplications) {
      expect(encodeElementHex(multiplyBase(decodeScalarHex(vector.scalar)))).toBe(vector.element);
    }
  });
});
