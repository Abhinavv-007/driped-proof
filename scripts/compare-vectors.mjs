import { readFile } from "node:fs/promises";
import process from "node:process";
import { TextEncoder } from "node:util";
import {
  consistencyProof,
  encodeBase64,
  inclusionProof,
  leafHash,
  rootFromLeaves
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
  for (const tree of vectors.trees) {
    const entries = Array.from(
      { length: tree.size },
      (_, index) => new TextEncoder().encode(`driped-proof/${tree.tree}/${index}`)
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
        throw new Error(`Consistency proof mismatch for vector ${tree.tree}, old size ${item.oldSize}`);
      }
      consistencyProofs += 1;
    }
  }
  process.stdout.write(
    `Compared ${roots} roots, ${inclusionProofs} inclusion proofs, and ${consistencyProofs} consistency proofs.\n`
  );
}
