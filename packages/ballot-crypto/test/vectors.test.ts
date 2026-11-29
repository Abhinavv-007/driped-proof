import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyElectionBundle } from "../src/verify.js";
import { verifyBallot } from "../src/ballot.js";
import { decodeElementHex, decodeScalarHex, encodeElementHex, multiplyBase } from "../src/group.js";
import { validateManifest } from "../src/manifest.js";
import { jcsBytes } from "@driped/proof";
import type { ElectionBundle, VerifyElectionOptions } from "../src/verify.js";
import type { Ballot } from "../src/ballot.js";
import type { BallotManifest } from "../src/manifest.js";

interface BallotVectorFile {
  logKey: string;
  valid: ElectionBundle;
  validRevote: ElectionBundle;
  prototypeSafeIds: ElectionBundle;
  bodySizeBoundary: {
    manifest: BallotManifest;
    oversizedManifest: BallotManifest;
    publicKey: string;
    credential: string;
    ballot: Ballot;
    shortIdCase: {
      manifest: BallotManifest;
      publicKey: string;
      credential: string;
      ballot: Ballot;
    };
  };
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

  it("uses the last ballot when a revote changes the winner", () => {
    const base = verifyElectionBundle(vectors.valid, opts);
    const revote = verifyElectionBundle(vectors.validRevote, opts);
    expect(base.totals?.mayor).toEqual({ alice: 0, bob: 1, carol: 0 });
    expect(revote).toMatchObject({ ok: true, errors: [] });
    expect(revote.totals?.mayor).toEqual({ alice: 1, bob: 0, carol: 0 });
  });

  it("handles prototype-sensitive question and option identifiers", () => {
    const bundle = vectors.prototypeSafeIds;
    const manifest = bundle.entries[0]?.body as {
      questions: Array<{ id: string; options: Array<{ id: string }> }>;
    };
    expect(manifest.questions[0]?.id).toBe("__proto__");
    expect(manifest.questions[0]?.options[0]?.id).toBe("constructor");

    const result = verifyElectionBundle(bundle, opts);
    expect(result).toMatchObject({ ok: true, errors: [] });
    expect(result.totals).toEqual(
      Object.fromEntries([
        [
          "__proto__",
          Object.fromEntries([
            ["constructor", 1],
            ["other", 0]
          ])
        ]
      ])
    );
  });

  it("accepts and verifies a cast just below the deterministic body-size limit", () => {
    const boundary = vectors.bodySizeBoundary;
    validateManifest(boundary.manifest);
    const bodySize = jcsBytes(boundary.ballot).length;
    expect(bodySize).toBeLessThan(65_536);
    expect(65_536 - bodySize).toBeLessThan(1_000);
    expect(
      verifyBallot(
        boundary.manifest,
        decodeElementHex(boundary.publicKey),
        boundary.ballot,
        new Set([boundary.credential])
      )
    ).toBe(true);
    expect(() => validateManifest(boundary.oversizedManifest)).toThrow();

    const shortIdCase = boundary.shortIdCase;
    validateManifest(shortIdCase.manifest);
    expect(jcsBytes(shortIdCase.ballot).length).toBeLessThan(65_536);
    expect(
      verifyBallot(
        shortIdCase.manifest,
        decodeElementHex(shortIdCase.publicKey),
        shortIdCase.ballot,
        new Set([shortIdCase.credential])
      )
    ).toBe(true);
  });

  it("matches the Proof Core election identifier grammar", () => {
    const manifest = vectors.valid.entries[0]?.body as BallotManifest;
    for (const id of ["a".repeat(8), "a".repeat(63)]) {
      const accepted = structuredClone(manifest);
      accepted.id = id;
      expect(() => validateManifest(accepted)).not.toThrow();
    }
    for (const id of ["a".repeat(7), "a".repeat(64), `-${"a".repeat(7)}`, `A${"a".repeat(7)}`]) {
      const rejected = structuredClone(manifest);
      rejected.id = id;
      expect(() => validateManifest(rejected)).toThrow();
    }

    for (const id of ["a".repeat(7), "a".repeat(64)]) {
      const bundle = structuredClone(vectors.valid);
      bundle.origin = `proof.driped.in/ballot/${id}`;
      expect(verifyElectionBundle(bundle, opts).errors).toEqual(["BUNDLE_INVALID"]);
    }
  });

  it("includes the required election-semantic mutation vectors", () => {
    const names = new Set(vectors.mutations.map((mutation) => mutation.name));
    expect([...names]).toEqual(
      expect.arrayContaining([
        "manifest-invalid-bounds",
        "manifest-body-limit",
        "cast-extra-key",
        "trustee-commit-flipped-k-pok-c",
        "trustee-commit-flipped-e-pok-u",
        "duplicate-trustee-commit-index",
        "shares-before-all-commits",
        "trustee-shares-n-minus-two",
        "trustee-shares-unsorted-targets",
        "credentials-not-ascending",
        "credential-total-not-voters",
        "cast-before-open",
        "cast-after-close",
        "cast-unknown-credential",
        "cast-bad-signature",
        "cast-duplicate",
        "cast-replay-superseded",
        "cast-prev-chain-mismatch",
        "cast-range-proof-flipped-c",
        "cast-sum-proof-flipped-u",
        "cast-option-missing",
        "cast-options-reordered",
        "cast-noncanonical-alpha",
        "partial-decrypt-flipped-u",
        "fewer-than-threshold-partials",
        "result-wrong-totals-cell",
        "result-wrong-counted",
        "result-trustees-not-backed-by-partials"
      ])
    );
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
