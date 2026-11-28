import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  RightEdge,
  commit,
  consistencyProof,
  decodeBase64,
  decodeEntry,
  encodeBase64,
  encodeEntry,
  entryBundlePathsForSize,
  formatCheckpoint,
  inclusionProof,
  jcs,
  leafHash,
  nodeHash,
  parseCheckpoint,
  parseEntryBundle,
  parseTileBytes,
  rootFromLeaves,
  rootFromTiles,
  signNote,
  tilePath,
  verifyCheckpoint,
  verifyConsistency,
  verifyInclusion,
  verifyReceipt,
  verifyCommitment,
  verifierKeyForSeed
} from "../src/index.js";
import type { Hash } from "../src/index.js";

interface Vector {
  seed: number;
  trees: Array<{
    tree: number;
    size: number;
    root: string;
    inclusion: Array<{ index: number; proof: string[] }>;
    consistency: Array<{ oldSize: number; proof: string[] }>;
  }>;
  tiles: Array<{ size: number; path: string; content: string }>;
  entryBundles: Array<{ size: number; path: string; content: string }>;
  checkpoint: string;
  verifierKey: string;
  cosignedCheckpoint: string;
  cosignerKey: string;
  receiptEntry: string;
  receiptProof: string[];
}

const vectors = JSON.parse(
  await readFile(
    fileURLToPath(new URL("../../../spec/vectors/compact.json", import.meta.url)),
    "utf8"
  )
) as Vector;

function goEntry(tree: number, index: number): Uint8Array {
  return new TextEncoder().encode(`driped-proof/${tree}/${index}`);
}

function hashList(values: string[]): Hash[] {
  return values.map(decodeBase64);
}

describe("RFC 6962 Merkle operations", () => {
  it("matches the RFC leaf and empty-tree known answers", () => {
    expect(
      Array.from(leafHash(new Uint8Array()), (byte) => byte.toString(16).padStart(2, "0")).join("")
    ).toBe("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
    expect(encodeBase64(rootFromLeaves([]))).toBe("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    expect(encodeBase64(nodeHash(new Uint8Array(32), new Uint8Array(32)))).toHaveLength(44);
  });

  it("matches deterministic roots and inclusion/consistency proofs from Go", () => {
    for (const vector of vectors.trees) {
      const entries = Array.from({ length: vector.size }, (_, index) =>
        goEntry(vector.tree, index)
      );
      const root = rootFromLeaves(entries);
      expect(encodeBase64(root)).toBe(vector.root);
      const hashAt = (index: bigint): Hash => leafHash(entries[Number(index)] ?? new Uint8Array());

      for (const item of vector.inclusion) {
        const proof = hashList(item.proof);
        expect(inclusionProof(item.index, vector.size, hashAt).map(encodeBase64)).toEqual(
          item.proof
        );
        expect(
          verifyInclusion(hashAt(BigInt(item.index)), item.index, vector.size, proof, root)
        ).toBe(true);
        const changed = root.slice();
        changed[0] = (changed[0] ?? 0) ^ 1;
        expect(
          verifyInclusion(hashAt(BigInt(item.index)), item.index, vector.size, proof, changed)
        ).toBe(false);
      }

      for (const item of vector.consistency) {
        const proof = hashList(item.proof);
        const oldRoot = rootFromLeaves(entries.slice(0, item.oldSize));
        expect(consistencyProof(item.oldSize, vector.size, hashAt).map(encodeBase64)).toEqual(
          item.proof
        );
        expect(verifyConsistency(item.oldSize, vector.size, oldRoot, root, proof)).toBe(true);
      }
    }
  });

  it("rejects invalid indexes, sizes, proof lengths, and mutated proofs", () => {
    const entries = [new Uint8Array([1]), new Uint8Array([2]), new Uint8Array([3])];
    const hashes = entries.map(leafHash);
    const root = rootFromLeaves(entries);
    const proof = inclusionProof(1, 3, (index) => hashes[Number(index)] ?? new Uint8Array());
    expect(() =>
      inclusionProof(3, 3, (index) => hashes[Number(index)] ?? new Uint8Array())
    ).toThrow();
    expect(() => consistencyProof(4, 3, () => new Uint8Array(32))).toThrow();
    expect(verifyInclusion(hashes[1] ?? new Uint8Array(), 1, 3, proof.slice(1), root)).toBe(false);
    const changed = (proof[0] ?? new Uint8Array(32)).slice();
    changed[0] = (changed[0] ?? 0) ^ 1;
    expect(
      verifyInclusion(hashes[1] ?? new Uint8Array(), 1, 3, [changed, ...proof.slice(1)], root)
    ).toBe(false);
    expect(verifyConsistency(0, 3, root, root, [new Uint8Array(32)])).toBe(false);
  });

  it("property-checks proof generation, verification, and mutations", () => {
    const numRuns = process.env.DEEP === "1" ? 100_000 : 1_000;
    fc.assert(
      fc.property(
        fc.array(fc.uint8Array({ maxLength: 24 }), { minLength: 1, maxLength: 12 }),
        fc.nat(),
        (entries, seed) => {
          const index = seed % entries.length;
          const hashes = entries.map(leafHash);
          const hashAt = (at: bigint): Hash => hashes[Number(at)] ?? new Uint8Array();
          const proof = inclusionProof(index, entries.length, hashAt);
          const root = rootFromLeaves(entries);
          expect(
            verifyInclusion(hashes[index] ?? new Uint8Array(), index, entries.length, proof, root)
          ).toBe(true);
          const changed = root.slice();
          changed[0] = (changed[0] ?? 0) ^ 1;
          expect(
            verifyInclusion(
              hashes[index] ?? new Uint8Array(),
              index,
              entries.length,
              proof,
              changed
            )
          ).toBe(false);
        }
      ),
      { numRuns }
    );
  });
});

describe("compact ranges, tiles, and bundles", () => {
  it("round-trips a compact right edge and matches direct roots", () => {
    const edge = new RightEdge();
    const leaves = Array.from({ length: 23 }, (_, index) => leafHash(goEntry(42, index)));
    for (const leaf of leaves) edge.append(leaf);
    expect(encodeBase64(edge.root())).toBe(
      encodeBase64(rootFromLeaves(leaves.map((_, index) => goEntry(42, index))))
    );
    const restored = RightEdge.deserialize(edge.serialize());
    expect(restored.size).toBe(23n);
    expect(encodeBase64(restored.root())).toBe(encodeBase64(edge.root()));
  });

  it("matches C2SP tile paths and calculates roots using tile bytes only", async () => {
    expect(tilePath(0, 1000)).toBe("tile/0/x001/000");
    expect(entryBundlePathsForSize(257)).toEqual(["tile/entries/000", "tile/entries/001.p/1"]);
    for (const size of [1, 255, 256, 257, 513]) {
      const tileSet = vectors.tiles.filter((tile) => tile.size === size);
      const tileMap = new Map(tileSet.map((tile) => [tile.path, decodeBase64(tile.content)]));
      const reader = {
        readTiles: async (paths: readonly string[]) =>
          paths.map((path) => tileMap.get(path) ?? new Uint8Array())
      };
      const entries = Array.from({ length: size }, (_, index) => goEntry(999, index));
      expect(encodeBase64(await rootFromTiles(size, reader))).toBe(
        encodeBase64(rootFromLeaves(entries))
      );
      for (const tile of tileSet)
        expect(parseTileBytes(decodeBase64(tile.content)).length).toBeGreaterThan(0);
    }
    for (const bundle of vectors.entryBundles) {
      expect(parseEntryBundle(decodeBase64(bundle.content)).length).toBeGreaterThan(0);
    }
    expect(() => parseEntryBundle(Uint8Array.of(0))).toThrow();
  });
});

describe("protocol encodings and receipt verification", () => {
  it("canonicalizes JSON and validates commitments and entries", () => {
    expect(jcs({ z: 1, a: [true, "x"] })).toBe('{"a":[true,"x"],"z":1}');
    expect(() => jcs(Number.NaN)).toThrow();
    const salt = new Uint8Array(32).fill(7);
    const event = { b: 2, a: 1 };
    const commitment = commit(event, salt);
    expect(verifyCommitment(event, salt, commitment.c)).toBe(true);
    expect(verifyCommitment({ a: 2, b: 2 }, salt, commitment.c)).toBe(false);
    const entry = { v: 1 as const, kind: "receipt", t: 1_700_000_000, c: commitment.c };
    expect(decodeEntry(encodeEntry(entry))).toEqual(entry);
    expect(() =>
      decodeEntry(
        new TextEncoder().encode(
          '{"v":1,"kind":"x","t":1,"c":"' + "0".repeat(64) + '","extra":true}'
        )
      )
    ).toThrow();
  });

  it("parses strict checkpoint bodies and verifies signed checkpoint/receipt fixtures", () => {
    const checkpoint = parseCheckpoint(vectors.checkpoint);
    const separator = vectors.checkpoint.indexOf("\n\n");
    expect(formatCheckpoint(checkpoint)).toBe(vectors.checkpoint.slice(0, separator + 1));
    const verified = verifyCheckpoint(vectors.checkpoint, [vectors.verifierKey]);
    expect(verified.checkpoint.size).toBe(5n);
    expect(
      verifyCheckpoint(vectors.cosignedCheckpoint, [vectors.verifierKey], [vectors.cosignerKey])
        .cosigners
    ).toHaveLength(1);
    const seed = new Uint8Array(32).fill(0x42);
    expect(verifierKeyForSeed("proof.driped.in/root", seed)).toBe(vectors.verifierKey);
    expect(signNote(formatCheckpoint(checkpoint), "proof.driped.in/root", seed)).toBe(
      vectors.checkpoint
    );
    expect(() => parseCheckpoint(`origin\n01\n${encodeBase64(new Uint8Array(32))}\n`)).toThrow();
    expect(() => parseCheckpoint(`origin\n1\n${encodeBase64(new Uint8Array(32))}`)).toThrow();

    const receipt = {
      v: 1 as const,
      origin: "proof.driped.in/root",
      index: 2,
      entry: vectors.receiptEntry,
      checkpoint: vectors.checkpoint,
      proof: vectors.receiptProof
    };
    const result = verifyReceipt(receipt, [vectors.verifierKey]);
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.entry.kind).toBe("fixture");
  });
});
