import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  NOTE_SIGNATURE_TYPE,
  ProofError,
  RightEdge,
  buildTileBytes,
  cosignCheckpoint,
  decodeBase64,
  decodeEntry,
  encodeBase64,
  encodeEntry,
  encodeEntryBundle,
  entryBundlePath,
  equalBytes,
  formatCheckpoint,
  formatVerifierKey,
  inclusionProof,
  inclusionProofFromTiles,
  jcs,
  leafHash,
  parseCheckpoint,
  parseEntryBundle,
  parseSignedNote,
  parseVerifierKey,
  planTileWrites,
  rootFromLeafHashes,
  rootFromLeaves,
  rootFromTiles,
  signNote,
  tilePath,
  consistencyProof,
  consistencyProofFromTiles,
  verifyCheckpoint,
  verifyConsistency,
  verifyInclusion,
  verifyReceipt,
  verifierKeyForCosignerSeed,
  verifierKeyForSeed,
  type Hash,
  type VerifyReceiptOptions
} from "../src/index.js";

interface Vectors {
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
) as Vectors;
const encoder = new TextEncoder();
const deepRuns = process.env.DEEP === "1" ? 100_000 : 1_000;
const logSeed = new Uint8Array(32).fill(0x52);
const logName = "robustness/log";
const logKey = verifierKeyForSeed(logName, logSeed);
const witnessName = "robustness/witness";
const witnessSeed = new Uint8Array(32).fill(0x74);
const witnessKey = verifierKeyForCosignerSeed(witnessName, witnessSeed);

function testEntry(index: number): Uint8Array {
  return encodeEntry({
    v: 1,
    kind: `event-${index}`,
    t: 1_700_000_000 + index,
    c: index.toString(16).padStart(64, "0")
  });
}

function makeTileReader(size: number): {
  entries: Uint8Array[];
  objects: Map<string, Uint8Array>;
  reader: { readTiles(paths: readonly string[]): Promise<Uint8Array[]> };
} {
  const entries = Array.from({ length: size }, (_, index) => testEntry(index));
  const stored = new Map<string, Uint8Array>();
  let nodes: Hash[] = entries.map(leafHash);
  let level = 0;
  while (nodes.length > 0) {
    for (let start = 0; start < nodes.length; start += 256) {
      const width = Math.min(256, nodes.length - start);
      stored.set(
        tilePath(level, start / 256, width < 256 ? width : undefined),
        buildTileBytes(nodes.slice(start, start + width))
      );
    }
    if (nodes.length < 256) break;
    const next: Hash[] = [];
    for (let start = 0; start + 256 <= nodes.length; start += 256) {
      const edge = new RightEdge();
      for (const hash of nodes.slice(start, start + 256)) edge.append(hash);
      next.push(edge.root());
    }
    nodes = next;
    level += 1;
  }
  for (let start = 0; start < entries.length; start += 256) {
    const width = Math.min(256, entries.length - start);
    stored.set(
      entryBundlePath(start / 256, width < 256 ? width : undefined),
      encodeEntryBundle(entries.slice(start, start + width))
    );
  }
  return {
    entries,
    objects: stored,
    reader: {
      readTiles: async (paths) => paths.map((path) => stored.get(path) ?? new Uint8Array())
    }
  };
}

async function expectTilePlanMatches(prevSize: number, batchSize: number): Promise<void> {
  const previous = makeTileReader(prevSize);
  const additions = Array.from({ length: batchSize }, (_, index) => testEntry(prevSize + index));
  const finalTree = makeTileReader(prevSize + batchSize);
  const writes = await planTileWrites(
    BigInt(prevSize),
    async (path) => previous.objects.get(path) ?? null,
    additions.map(leafHash),
    additions
  );
  const changedPaths = [...finalTree.objects]
    .filter(([path, bytes]) => {
      const oldBytes = previous.objects.get(path);
      return oldBytes === undefined || !equalBytes(oldBytes, bytes);
    })
    .map(([path]) => path)
    .sort();

  expect([...writes.keys()].sort()).toEqual(changedPaths);
  for (const [path, bytes] of writes) {
    expect(bytes).toEqual(finalTree.objects.get(path));
  }
}

function signedFixture(): {
  body: string;
  signed: string;
  entries: Uint8Array[];
  receipt: Record<string, unknown>;
  root: Hash;
} {
  const entries = [testEntry(11), testEntry(12), testEntry(13)];
  const root = rootFromLeaves(entries);
  const body = formatCheckpoint({ origin: "robustness/log", size: 3n, root, extensions: [] });
  const signed = signNote(body, logName, logSeed);
  const proof = inclusionProof(1, entries.length, (index) =>
    leafHash(entries[Number(index)] ?? new Uint8Array())
  );
  const receipt = {
    v: 1,
    origin: "robustness/log",
    index: 1,
    entry: encodeBase64(entries[1] ?? new Uint8Array()),
    checkpoint: signed,
    proof: proof.map(encodeBase64)
  };
  return { body, signed, entries, receipt, root };
}

function addSignature(signed: string, name: string, signature: Uint8Array): string {
  return `${signed.trimEnd()}\n— ${name} ${encodeBase64(signature)}\n`;
}

function mutateText(value: string, seed: number): string {
  if ((seed & 1) === 0 || value.length === 0) return value;
  const index = seed % value.length;
  const character = value.charCodeAt(index) ?? 0;
  const replacement = String.fromCharCode(character < 0x7f ? character ^ 1 : 0x41);
  return `${value.slice(0, index)}${replacement}${value.slice(index + 1)}`;
}

function mutateBytes(value: Uint8Array, seed: number): Uint8Array {
  const output = value.slice();
  if ((seed & 1) !== 0 && output.length > 0) {
    const index = seed % output.length;
    output[index] = (output[index] ?? 0) ^ (1 << (seed % 8));
  }
  return output;
}

function onlyProofErrors(action: () => unknown): void {
  try {
    action();
  } catch (error) {
    if (!(error instanceof ProofError)) throw error;
  }
}

describe("RightEdge properties and serialization", () => {
  it("matches direct roots and round-trips random sequences", () => {
    fc.assert(
      fc.property(fc.array(fc.uint8Array({ maxLength: 32 }), { maxLength: 80 }), (entries) => {
        const edge = new RightEdge();
        for (const entry of entries) edge.append(leafHash(entry));
        expect(edge.root()).toEqual(rootFromLeaves(entries));
        const restored = RightEdge.deserialize(edge.serialize());
        expect(restored.size).toBe(BigInt(entries.length));
        expect(restored.root()).toEqual(edge.root());
      }),
      { numRuns: deepRuns }
    );
  });

  it.each(Array.from({ length: 25 }, (_, index) => index))(
    "keeps root and serialized round-trip at generated size %i",
    (index) => {
      const size = (index * 37) % 513;
      const entries = Array.from({ length: size }, (_, item) =>
        encoder.encode(`random/${index}/${item}`)
      );
      const edge = new RightEdge();
      for (const entry of entries) edge.append(leafHash(entry));
      expect(edge.root()).toEqual(rootFromLeaves(entries));
      expect(RightEdge.deserialize(edge.serialize()).root()).toEqual(edge.root());
    }
  );

  it.each(Array.from({ length: 12 }, (_, index) => index))(
    "rejects compact-range byte corruption and truncation case %i",
    (index) => {
      const edge = new RightEdge();
      for (let item = 0; item < 19; item += 1)
        edge.append(leafHash(encoder.encode(`${index}/${item}`)));
      const serialized = edge.serialize();
      const corrupted = serialized.slice();
      const offset = index % corrupted.length;
      corrupted[offset] = (corrupted[offset] ?? 0) ^ 1;
      expect(() => RightEdge.deserialize(corrupted)).toThrow(ProofError);
      expect(() =>
        RightEdge.deserialize(serialized.slice(0, serialized.length - 1 - (index % 20)))
      ).toThrow(ProofError);
    }
  );
});

describe("incremental tile write planning", () => {
  it.each([1, 255, 256, 257, 5_000])("plans an append batch of %i entries", async (batchSize) => {
    await expectTilePlanMatches(511, batchSize);
  });

  it.each([
    [255, 2],
    [65_535, 3],
    [65_536, 1],
    [65_537, 5_000]
  ])("plans an append from size %i with batch %i", async (prevSize, batchSize) => {
    await expectTilePlanMatches(prevSize, batchSize);
  });

  it("matches full in-memory tiles for property-generated append sizes and batches", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 0, max: 2_048 }),
        fc.integer({ min: 1, max: 5_000 }),
        async (prevSize, batchSize) => {
          await expectTilePlanMatches(prevSize, batchSize);
        }
      ),
      { numRuns: process.env.DEEP === "1" ? 20 : 8 }
    );
  });
});

describe("tile-only proofs and roots", () => {
  it.each([256, 65_536, 65_537])("matches in-memory proofs at exact size %i", async (size) => {
    const { entries, reader } = makeTileReader(size);
    const hashes = entries.map(leafHash);
    const hashAt = (index: bigint) => hashes[Number(index)] ?? new Uint8Array();
    const oldSize = size - 1;
    const oldRoot = rootFromLeaves(entries.slice(0, oldSize));
    const root = rootFromLeaves(entries);
    const tileRoot = await rootFromTiles(size, reader);
    const tileInclusion = await inclusionProofFromTiles(size - 1, size, reader);
    const directInclusion = inclusionProof(size - 1, size, hashAt);
    const tileConsistency = await consistencyProofFromTiles(oldSize, size, reader);
    const directConsistency = consistencyProof(oldSize, size, hashAt);
    expect(tileRoot).toEqual(root);
    expect(tileInclusion).toEqual(directInclusion);
    expect(tileConsistency).toEqual(directConsistency);
    expect(
      verifyInclusion(
        leafHash(entries[size - 1] ?? new Uint8Array()),
        size - 1,
        size,
        tileInclusion,
        root
      )
    ).toBe(true);
    expect(verifyConsistency(oldSize, size, oldRoot, root, tileConsistency)).toBe(true);
  });

  it("matches random tile-only proofs for sizes up to 70,000", async () => {
    await fc.assert(
      fc.asyncProperty(fc.integer({ min: 1, max: 70_000 }), async (size) => {
        const { entries, reader } = makeTileReader(size);
        const hashes = entries.map(leafHash);
        const hashAt = (index: bigint) => hashes[Number(index)] ?? new Uint8Array();
        const index = size - 1;
        const oldSize = Math.max(1, Math.floor(size / 2));
        expect(await rootFromTiles(size, reader)).toEqual(rootFromLeaves(entries));
        expect(await inclusionProofFromTiles(index, size, reader)).toEqual(
          inclusionProof(index, size, hashAt)
        );
        expect(await consistencyProofFromTiles(oldSize, size, reader)).toEqual(
          consistencyProof(oldSize, size, hashAt)
        );
      }),
      { numRuns: process.env.DEEP === "1" ? 20 : 10 }
    );
  });

  it("requires the canonical empty-tree root for an empty old tree", () => {
    const root = rootFromLeaves([encoder.encode("one")]);
    expect(verifyConsistency(0, 1, rootFromLeafHashes([]), root, [])).toBe(true);
    expect(verifyConsistency(0, 1, new Uint8Array(32), root, [])).toBe(false);
    expect(verifyConsistency(0, 1, rootFromLeafHashes([]), root, [root])).toBe(false);
    const emptyRoot = rootFromLeafHashes([]);
    expect(verifyConsistency(0, 0, emptyRoot, emptyRoot, [])).toBe(true);
    expect(verifyConsistency(0, 0, new Uint8Array(32), new Uint8Array(32), [])).toBe(false);
    expect(verifyConsistency(1, 1, root, root, [])).toBe(true);
    expect(verifyConsistency(1, 1, root, new Uint8Array(32), [])).toBe(false);
    expect(verifyConsistency(1, 1, root, root, [root])).toBe(false);
  });

  it("parses zero-length entries and enforces the exact bundle width", () => {
    const bundle = encodeEntryBundle([new Uint8Array(), Uint8Array.of(1, 2)]);
    expect(parseEntryBundle(bundle, 2)).toEqual([new Uint8Array(), Uint8Array.of(1, 2)]);
    expect(() => parseEntryBundle(bundle, 1)).toThrow(ProofError);
    expect(() => parseEntryBundle(bundle, 3)).toThrow(ProofError);
    expect(() => parseEntryBundle(new Uint8Array(514))).toThrow(ProofError);
  });
});

describe("Merkle proof mutation rejection", () => {
  const entries = Array.from({ length: 9 }, (_, index) => encoder.encode(`proof/${index}`));
  const hashes = entries.map(leafHash);
  const root = rootFromLeaves(entries);
  const hashAt = (index: bigint) => hashes[Number(index)] ?? new Uint8Array();
  const inclusion = inclusionProof(4, entries.length, hashAt);
  const oldSize = 4;
  const oldRoot = rootFromLeaves(entries.slice(0, oldSize));
  const consistency = consistencyProof(oldSize, entries.length, hashAt);

  it("rejects every single-bit flip in inclusion path hashes", () => {
    for (let index = 0; index < inclusion.length; index += 1) {
      for (let byte = 0; byte < 32; byte += 1) {
        for (let bit = 0; bit < 8; bit += 1) {
          const changed = inclusion.map((hash) => hash.slice());
          const target = changed[index];
          if (target !== undefined) target[byte] = (target[byte] ?? 0) ^ (1 << bit);
          expect(
            verifyInclusion(hashes[4] ?? new Uint8Array(), 4, entries.length, changed, root)
          ).toBe(false);
        }
      }
    }
  });

  it("rejects every single-bit flip in consistency path hashes", () => {
    for (let index = 0; index < consistency.length; index += 1) {
      for (let byte = 0; byte < 32; byte += 1) {
        for (let bit = 0; bit < 8; bit += 1) {
          const changed = consistency.map((hash) => hash.slice());
          const target = changed[index];
          if (target !== undefined) target[byte] = (target[byte] ?? 0) ^ (1 << bit);
          expect(verifyConsistency(oldSize, entries.length, oldRoot, root, changed)).toBe(false);
        }
      }
    }
  });

  it.each(["truncate", "extend", "reorder"])("rejects %s inclusion proof mutations", (mutation) => {
    let changed = inclusion.slice();
    if (mutation === "truncate") changed = changed.slice(1);
    if (mutation === "extend") changed = [...changed, new Uint8Array(32)];
    if (mutation === "reorder") changed = changed.reverse();
    expect(verifyInclusion(hashes[4] ?? new Uint8Array(), 4, entries.length, changed, root)).toBe(
      false
    );
  });

  it.each(["truncate", "extend", "reorder"])(
    "rejects %s consistency proof mutations",
    (mutation) => {
      let changed = consistency.slice();
      if (mutation === "truncate") changed = changed.slice(1);
      if (mutation === "extend") changed = [...changed, new Uint8Array(32)];
      if (mutation === "reorder") changed = changed.reverse();
      expect(verifyConsistency(oldSize, entries.length, oldRoot, root, changed)).toBe(false);
    }
  );

  it("rejects wrong inclusion indexes and tree sizes", () => {
    expect(verifyInclusion(hashes[4] ?? new Uint8Array(), 3, entries.length, inclusion, root)).toBe(
      false
    );
    expect(
      verifyInclusion(hashes[4] ?? new Uint8Array(), 4, entries.length - 1, inclusion, root)
    ).toBe(false);
    expect(
      verifyInclusion(
        hashes[4] ?? new Uint8Array(),
        entries.length,
        entries.length,
        inclusion,
        root
      )
    ).toBe(false);
  });

  it("rejects wrong consistency sizes", () => {
    expect(verifyConsistency(oldSize + 1, entries.length, oldRoot, root, consistency)).toBe(false);
    expect(verifyConsistency(oldSize, entries.length - 1, oldRoot, root, consistency)).toBe(false);
  });
});

describe("signed-note mutation fuzz", () => {
  it(
    "keeps five parser and verification paths typed and rejects changed authenticated data",
    async () => {
      const fixture = signedFixture();
      const bundle = encodeEntryBundle([fixture.entries[1] ?? new Uint8Array()]);
      const encodedEntry = fixture.entries[1] ?? new Uint8Array();
      const runsPerInput = (process.env.DEEP === "1" ? 100_000 : 1_000) / 5;
      const categories = [
        "checkpoint",
        "verifier key",
        "receipt JSON",
        "entry JSON",
        "entry bundle"
      ] as const;

      for (const category of categories) {
        const batchSize = process.env.DEEP === "1" ? 1_000 : runsPerInput;
        for (let completed = 0; completed < runsPerInput; completed += batchSize) {
          fc.assert(
            fc.property(fc.integer({ min: 0, max: 0xffffffff }), (seed) => {
              if (category === "checkpoint") {
                const changedNote = mutateText(fixture.signed, seed);
                onlyProofErrors(() => parseSignedNote(changedNote));
                let accepted = false;
                try {
                  verifyCheckpoint(changedNote, [logKey]);
                  accepted = true;
                } catch (error) {
                  if (!(error instanceof ProofError)) throw error;
                }
                expect(accepted).toBe(changedNote === fixture.signed);
              } else if (category === "verifier key") {
                const changedKey = mutateText(logKey, seed);
                onlyProofErrors(() => parseVerifierKey(changedKey));
                let accepted = false;
                try {
                  verifyCheckpoint(fixture.signed, [changedKey]);
                  accepted = true;
                } catch (error) {
                  if (!(error instanceof ProofError)) throw error;
                }
                expect(accepted).toBe(changedKey === logKey);
              } else if (category === "receipt JSON") {
                const validReceiptText = JSON.stringify(fixture.receipt);
                const changedReceiptText = mutateText(validReceiptText, seed);
                let receiptAccepted = false;
                try {
                  receiptAccepted = verifyReceipt(JSON.parse(changedReceiptText) as unknown, [
                    logKey
                  ]).ok;
                } catch (error) {
                  if (!(error instanceof SyntaxError)) throw error;
                }
                expect(receiptAccepted).toBe(changedReceiptText === validReceiptText);
              } else if (category === "entry JSON") {
                const changedEntry = mutateBytes(encodedEntry, seed);
                let decodedEntry: ReturnType<typeof decodeEntry> | undefined;
                onlyProofErrors(() => {
                  decodedEntry = decodeEntry(changedEntry);
                });
                if (decodedEntry !== undefined) {
                  expect(
                    verifyInclusion(
                      leafHash(changedEntry),
                      1,
                      fixture.entries.length,
                      inclusionProof(1, fixture.entries.length, (index) =>
                        leafHash(fixture.entries[Number(index)] ?? new Uint8Array())
                      ),
                      fixture.root
                    )
                  ).toBe(changedEntry.toString() === encodedEntry.toString());
                }
              } else {
                const changedBundle = mutateBytes(bundle, seed);
                let parsedBundle: Uint8Array[] | undefined;
                onlyProofErrors(() => {
                  parsedBundle = parseEntryBundle(changedBundle, 1);
                });
                if (parsedBundle !== undefined) {
                  expect(
                    verifyInclusion(
                      leafHash(parsedBundle[0] ?? new Uint8Array()),
                      1,
                      fixture.entries.length,
                      inclusionProof(1, fixture.entries.length, (index) =>
                        leafHash(fixture.entries[Number(index)] ?? new Uint8Array())
                      ),
                      fixture.root
                    )
                  ).toBe(changedBundle.toString() === bundle.toString());
                }
              }
            }),
            { numRuns: Math.min(batchSize, runsPerInput - completed) }
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        }
      }
    },
    process.env.DEEP === "1" ? 180_000 : 30_000
  );
});

describe("RFC 8785 canonicalization vectors", () => {
  it.each([
    [1e21, "1e+21"],
    [1e-7, "1e-7"],
    [-0, "0"],
    [Number("333333333.33333329"), "333333333.3333333"],
    [Number.MIN_VALUE, "5e-324"]
  ])("serializes number vector %s", (value, expected) => {
    expect(jcs(value)).toBe(expected);
  });

  it("escapes required JSON characters canonically", () => {
    expect(jcs('\u0000\b\t\n\f\r"\\')).toBe('"\\u0000\\b\\t\\n\\f\\r\\"\\\\"');
  });

  it("sorts object keys by UTF-16 code units", () => {
    expect(jcs({ "\u20ac": "euro", "\r": "cr", "\ud83d\ude00": "emoji" })).toBe(
      '{"\\r":"cr","€":"euro","😀":"emoji"}'
    );
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])(
    "rejects non-finite number %s",
    (value) => {
      expect(() => jcs(value)).toThrow(ProofError);
    }
  );
});

describe("strict checkpoint and receipt behavior", () => {
  const zeroRoot = encodeBase64(new Uint8Array(32));
  const checkpointCases = [
    ["leading zeros", `origin\n01\n${zeroRoot}\n`],
    ["size above signed 64-bit maximum", `origin\n9223372036854775808\n${zeroRoot}\n`],
    ["noncanonical base64", `origin\n1\n${zeroRoot}=\n`],
    ["carriage return", `origin\r\n1\n${zeroRoot}\n`],
    ["missing final newline", `origin\n1\n${zeroRoot}`],
    ["empty extension", `origin\n1\n${zeroRoot}\n\n`],
    [
      "more than 100 extension lines",
      `origin\n1\n${zeroRoot}\n${Array.from({ length: 101 }, (_, i) => `ext-${i}`).join("\n")}\n`
    ]
  ] as const;

  it.each(checkpointCases)("rejects checkpoint with %s", (_name, body) => {
    expect(() => parseCheckpoint(body)).toThrow(ProofError);
  });

  it("rejects signed notes over 1 MiB", () => {
    expect(() => parseSignedNote(`${"x".repeat(1_048_577)}\n\n— signer AAAA\n`)).toThrow(
      ProofError
    );
  });

  it("rejects duplicate signature lines", () => {
    const line = vectors.checkpoint.slice(vectors.checkpoint.indexOf("\n\n") + 2).trimEnd();
    expect(() => parseSignedNote(`${vectors.checkpoint.trimEnd()}\n${line}\n`)).toThrow(ProofError);
  });

  it("rejects a known key with an invalid signature", () => {
    const separator = vectors.checkpoint.indexOf("\n\n");
    const body = vectors.checkpoint.slice(0, separator + 1);
    const parsed = parseSignedNote(vectors.checkpoint);
    const signature = parsed.signatures[0];
    if (signature === undefined) throw new Error("Checkpoint fixture has no signature");
    const changed = signature.value.slice();
    changed[0] = (changed[0] ?? 0) ^ 1;
    const forged = `${body}\n\n— ${signature.name} ${encodeBase64(
      Uint8Array.from([...signature.keyId, ...changed])
    )}\n`;
    expect(() => verifyCheckpoint(forged, [vectors.verifierKey])).toThrow(ProofError);
  });

  it("rejects a checkpoint with only untrusted signatures", () => {
    expect(() =>
      verifyCheckpoint(vectors.checkpoint, [
        verifierKeyForSeed("other/key", new Uint8Array(32).fill(9))
      ])
    ).toThrow(ProofError);
  });

  it("enforces only type 0x01 log keys and type 0x04 cosigner keys", () => {
    const body = formatCheckpoint({
      origin: "robustness/log",
      size: 3n,
      root: signedFixture().root,
      extensions: []
    });
    const signed = signNote(body, logName, logSeed);
    expect(() => verifyCheckpoint(signed, [witnessKey])).toThrow(/Log keys must use/);
    expect(() => verifyCheckpoint(signed, [logKey], [logKey])).toThrow(/Cosigner keys must use/);
    expect(() => formatVerifierKey("unsupported/key", 0x06, new Uint8Array(32))).toThrow(
      "Unsupported verifier-key signature type"
    );
    const unsupportedMaterial = encodeBase64(Uint8Array.of(0x06, ...new Uint8Array(32)));
    expect(() => parseVerifierKey(`unsupported/key+00000000+${unsupportedMaterial}`)).toThrow(
      "Unsupported verifier-key signature type"
    );
    expect(NOTE_SIGNATURE_TYPE).toEqual({ ed25519: 1, ed25519Cosignature: 4 });
  });

  it("verifies timestamped cosignatures, exposes timestamps, and counts distinct key IDs", () => {
    const fixture = signedFixture();
    const first = cosignCheckpoint(fixture.body, witnessName, witnessSeed, 1_700_000_000);
    const otherSeed = new Uint8Array(32).fill(0x75);
    const secondName = "robustness/witness";
    const secondKey = verifierKeyForCosignerSeed(secondName, otherSeed);
    const second = cosignCheckpoint(fixture.body, secondName, otherSeed, 1_700_000_001);
    const signed = addSignature(
      addSignature(fixture.signed, witnessName, first),
      secondName,
      second
    );
    const verified = verifyCheckpoint(signed, [logKey], [witnessKey, secondKey], {
      now: 1_700_000_001
    });
    expect(verified.cosigners).toHaveLength(2);
    expect(verified.cosigners.map((item) => item.timestamp)).toEqual([
      1_700_000_000n,
      1_700_000_001n
    ]);
  });

  it("rejects cosignatures more than ten minutes ahead", () => {
    const fixture = signedFixture();
    const signature = cosignCheckpoint(fixture.body, witnessName, witnessSeed, 1_700_000_000);
    const signed = addSignature(fixture.signed, witnessName, signature);
    expect(() => verifyCheckpoint(signed, [logKey], [witnessKey], { now: 1_699_999_399 })).toThrow(
      /more than 10 minutes/
    );
    expect(
      verifyCheckpoint(signed, [logKey], [witnessKey], { now: 1_699_999_400 }).cosigners
    ).toHaveLength(1);
  });

  it("returns verified entry, checkpoint, and cosigners from receipts", () => {
    const receipt = {
      v: 1,
      origin: "proof.driped.in/root",
      index: 2,
      entry: vectors.receiptEntry,
      checkpoint: vectors.checkpoint,
      proof: vectors.receiptProof
    };
    const result = verifyReceipt(receipt, [vectors.verifierKey]);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.entry.kind).toBe("fixture");
      expect(result.checkpoint.size).toBe(5n);
      expect(result.cosigners).toEqual([]);
    }
  });

  it.each([
    [
      "expected origin",
      (receipt: Record<string, unknown>, options: VerifyReceiptOptions) => {
        options.expectedOrigin = "wrong/log";
      },
      /expected origin/
    ],
    [
      "expected commitment",
      (_receipt: Record<string, unknown>, options: VerifyReceiptOptions) => {
        options.expectedCommitment = "1".repeat(64);
      },
      /expected commitment/
    ],
    [
      "index outside tree",
      (receipt: Record<string, unknown>) => {
        receipt.index = 5;
      },
      /outside checkpoint/
    ],
    [
      "unknown field",
      (receipt: Record<string, unknown>) => {
        receipt.unexpected = true;
      },
      /unknown fields/
    ]
  ])("returns a clear receipt failure for %s", (_name, change, reason) => {
    const receipt = {
      v: 1,
      origin: "proof.driped.in/root",
      index: 2,
      entry: vectors.receiptEntry,
      checkpoint: vectors.checkpoint,
      proof: vectors.receiptProof
    } as Record<string, unknown>;
    const options: VerifyReceiptOptions = {};
    change(receipt, options);
    const result = verifyReceipt(receipt, [vectors.verifierKey], options);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toMatch(reason);
  });

  it("applies receipt witness thresholds and validates the expected commitment", () => {
    const receipt = {
      v: 1,
      origin: "proof.driped.in/root",
      index: 2,
      entry: vectors.receiptEntry,
      checkpoint: vectors.cosignedCheckpoint,
      proof: vectors.receiptProof
    };
    const commitment = decodeEntry(decodeBase64(vectors.receiptEntry)).c;
    expect(
      verifyReceipt(receipt, [vectors.verifierKey], {
        cosignerKeys: [vectors.cosignerKey],
        minCosigners: 1,
        expectedCommitment: commitment
      }).ok
    ).toBe(true);
    const failed = verifyReceipt(receipt, [vectors.verifierKey], {
      cosignerKeys: [vectors.cosignerKey],
      minCosigners: 2
    });
    expect(failed.ok).toBe(false);
    if (!failed.ok) expect(failed.reason).toMatch(/enough trusted cosignatures/);
  });

  it("keeps canonical vkey parsing compatible with base64 plus characters", () => {
    expect(parseVerifierKey(vectors.verifierKey).signatureType).toBe(NOTE_SIGNATURE_TYPE.ed25519);
  });
});
