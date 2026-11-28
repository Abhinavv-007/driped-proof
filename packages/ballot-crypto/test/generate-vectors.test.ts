import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { it } from "vitest";
import {
  decodeBase64,
  formatCheckpoint,
  parseCheckpoint,
  rootFromLeaves,
  signNote
} from "@driped/proof";
import { sha512 } from "@noble/hashes/sha2.js";
import { encodeElementHex, encodeScalarHex, multiplyBase, reduceWide } from "../src/group.js";
import { makeElectionFixture } from "./fixture.js";

const generate = process.env.GENERATE_BALLOT_VECTORS === "1" ? it : it.skip;

generate("writes the deterministic Glass Ballot cross-implementation vector file", async () => {
  const fixture = await makeElectionFixture(1);
  const logSeed = new Uint8Array(32).fill(9);
  const repack = (entries: typeof fixture.bundle.entries, rootOverride?: Uint8Array) => {
    const root = rootOverride ?? rootFromLeaves(entries.map((entry) => decodeBase64(entry.entry)));
    const checkpoint = signNote(
      formatCheckpoint({
        origin: fixture.bundle.origin,
        size: BigInt(entries.length),
        root,
        extensions: []
      }),
      "log.example",
      logSeed
    );
    return { ...fixture.bundle, checkpoint, entries };
  };
  const clone = () => structuredClone(fixture.bundle);

  const wrongIndex = clone();
  wrongIndex.entries[1]!.index = 9;

  const invalidEntry = clone();
  invalidEntry.entries[1]!.entry = "!";

  const badBody = clone();
  const body = structuredClone(badBody.entries[0]!.body) as Record<string, unknown>;
  body.title = "mutated";
  badBody.entries[0]!.body = body;

  const wrongOrigin = clone();
  wrongOrigin.origin = "proof.driped.in/ballot/other-election";

  const trailingNewlineOrigin = clone();
  trailingNewlineOrigin.origin = `${trailingNewlineOrigin.origin}\n`;

  const wrongSize = clone();
  wrongSize.entries.pop();

  const wrongRoot = parseCheckpoint(fixture.bundle.checkpoint).root.slice();
  wrongRoot[0] = (wrongRoot[0] ?? 0) ^ 1;
  const wrongRootBundle = repack(clone().entries, wrongRoot);

  const wrongOrder = clone();
  const firstCommit = wrongOrder.entries[1]!;
  const firstShares = wrongOrder.entries[4]!;
  const swappedBytes = firstCommit.entry;
  const swappedBody = firstCommit.body;
  firstCommit.entry = firstShares.entry;
  firstCommit.body = firstShares.body;
  firstShares.entry = swappedBytes;
  firstShares.body = swappedBody;
  const wrongOrderBundle = repack(wrongOrder.entries);

  const vectors = [];
  for (let index = 0; index < 200; index += 1) {
    const seed = sha512(new TextEncoder().encode(`ballot-ristretto-vector-${index}`));
    const scalar = reduceWide(seed);
    vectors.push({
      scalar: encodeScalarHex(scalar),
      element: encodeElementHex(multiplyBase(scalar))
    });
  }
  const output = {
    logKey: fixture.opts.logKey,
    valid: fixture.bundle,
    mutations: [
      { name: "wrong-index", bundle: wrongIndex, expected: "ENTRY_INDEX" },
      { name: "invalid-entry", bundle: invalidEntry, expected: "ENTRY_INVALID" },
      { name: "body-commitment", bundle: badBody, expected: "BODY_COMMITMENT" },
      { name: "checkpoint-origin", bundle: wrongOrigin, expected: "CHECKPOINT_ORIGIN" },
      {
        name: "origin-trailing-newline",
        bundle: trailingNewlineOrigin,
        expected: "BUNDLE_INVALID"
      },
      { name: "entry-count", bundle: wrongSize, expected: "ENTRY_COUNT" },
      { name: "root-mismatch", bundle: wrongRootBundle, expected: "ROOT_MISMATCH" },
      { name: "event-order", bundle: wrongOrderBundle, expected: "EVENT_ORDER" }
    ],
    ristrettoMultiplications: vectors
  };
  await writeFile(
    resolve(process.cwd(), "../../spec/vectors/ballot.json"),
    `${JSON.stringify(output, null, 2)}\n`
  );
});
