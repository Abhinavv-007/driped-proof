import { readFile } from "node:fs/promises";
import process from "node:process";
import { TextEncoder } from "node:util";
import {
  RightEdge,
  buildTileBytes,
  consistencyProof,
  encodeBase64,
  encodeEntryBundle,
  entryBundlePath,
  inclusionProof,
  leafHash,
  planTileWrites,
  rootFromLeaves,
  tilePath,
  verifyCheckpoint
} from "../packages/proof/dist/index.js";

const input = process.argv[2];
if (input === undefined) {
  process.stderr.write("Usage: node scripts/compare-vectors.mjs <vectors.json>\n");
  process.exitCode = 2;
} else {
  const vectors = JSON.parse(await readFile(input, "utf8"));
  let roots = 0;
  let inclusionProofs = 0;
  let consistencyProofs = 0;
  let tileContents = 0;
  let entryBundles = 0;
  for (const tree of vectors.trees) {
    const entries = Array.from({ length: tree.size }, (_, index) =>
      new TextEncoder().encode(`driped-proof/${tree.tree}/${index}`)
    );
    const root = rootFromLeaves(entries);
    if (encodeBase64(root) !== tree.root) throw new Error(`Root mismatch for vector ${tree.tree}`);
    roots += 1;
    const hashAt = (index) => leafHash(entries[Number(index)]);
    for (const item of tree.inclusion) {
      const proof = inclusionProof(item.index, tree.size, hashAt).map(encodeBase64);
      if (JSON.stringify(proof) !== JSON.stringify(item.proof)) {
        throw new Error(`Inclusion proof mismatch for vector ${tree.tree}, index ${item.index}`);
      }
      inclusionProofs += 1;
    }
    for (const item of tree.consistency) {
      const proof = consistencyProof(item.oldSize, tree.size, hashAt).map(encodeBase64);
      if (JSON.stringify(proof) !== JSON.stringify(item.proof)) {
        throw new Error(
          `Consistency proof mismatch for vector ${tree.tree}, old size ${item.oldSize}`
        );
      }
      consistencyProofs += 1;
    }
  }
  const cosigned = verifyCheckpoint(
    vectors.cosignedCheckpoint,
    [vectors.verifierKey],
    [vectors.cosignerKey]
  );
  if (cosigned.cosigners.length !== 1)
    throw new Error("Go cosignature did not verify in TypeScript");

  const expectedTiles = new Map(
    vectors.tiles.map((tile) => [`${tile.size}:${tile.path}`, tile.content])
  );
  const expectedBundles = new Map(
    vectors.entryBundles.map((bundle) => [`${bundle.size}:${bundle.path}`, bundle.content])
  );
  const sizes = [
    ...new Set([
      ...vectors.tiles.map((tile) => tile.size),
      ...vectors.entryBundles.map((bundle) => bundle.size)
    ])
  ].sort((left, right) => left - right);
  const previousObjects = new Map();
  let previousSize = 0;

  for (const size of sizes) {
    const entries = Array.from({ length: size }, (_, index) =>
      new TextEncoder().encode(`driped-proof/999/${index}`)
    );
    const leafHashes = entries.map(leafHash);
    const sequencer = new RightEdge();
    for (const hash of leafHashes) sequencer.append(hash);
    if (encodeBase64(sequencer.root()) !== encodeBase64(rootFromLeaves(entries))) {
      throw new Error(`RightEdge root mismatch for tile sequence size ${size}`);
    }

    let level = 0;
    let nodes = leafHashes;
    while (nodes.length > 0) {
      for (let start = 0; start < nodes.length; start += 256) {
        const width = Math.min(256, nodes.length - start);
        const path = tilePath(level, start / 256, width < 256 ? width : undefined);
        const actual = encodeBase64(buildTileBytes(nodes.slice(start, start + width)));
        if (expectedTiles.get(`${size}:${path}`) !== actual) {
          throw new Error(`Tile bytes mismatch for size ${size}, path ${path}`);
        }
        tileContents += 1;
      }
      if (nodes.length < 256) break;
      const next = [];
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
      const path = entryBundlePath(start / 256, width < 256 ? width : undefined);
      const actual = encodeBase64(encodeEntryBundle(entries.slice(start, start + width)));
      if (expectedBundles.get(`${size}:${path}`) !== actual) {
        throw new Error(`Entry bundle mismatch for size ${size}, path ${path}`);
      }
      entryBundles += 1;
    }

    const writes = await planTileWrites(
      BigInt(previousSize),
      async (path) => previousObjects.get(path) ?? null,
      leafHashes.slice(previousSize),
      entries.slice(previousSize)
    );
    for (const [path, bytes] of writes) {
      const expected =
        expectedTiles.get(`${size}:${path}`) ?? expectedBundles.get(`${size}:${path}`);
      if (expected === undefined || encodeBase64(bytes) !== expected) {
        throw new Error(`Incremental tile write mismatch for size ${size}, path ${path}`);
      }
      previousObjects.set(path, bytes);
    }
    for (const vector of vectors.tiles.filter((item) => item.size === size)) {
      const actual = previousObjects.get(vector.path);
      if (actual === undefined || encodeBase64(actual) !== vector.content) {
        throw new Error(`Incremental tile state mismatch for size ${size}, path ${vector.path}`);
      }
    }
    for (const vector of vectors.entryBundles.filter((item) => item.size === size)) {
      const actual = previousObjects.get(vector.path);
      if (actual === undefined || encodeBase64(actual) !== vector.content) {
        throw new Error(`Incremental entry state mismatch for size ${size}, path ${vector.path}`);
      }
    }
    previousSize = size;
  }
  process.stdout.write(
    `Compared ${roots} roots, ${inclusionProofs} inclusion proofs, ${consistencyProofs} consistency proofs, ${tileContents} tile contents, and ${entryBundles} entry bundles.\n`
  );
}
