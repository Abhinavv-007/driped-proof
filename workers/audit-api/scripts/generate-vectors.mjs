import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import process from "node:process";
import { TextEncoder } from "node:util";
import { zipSync } from "fflate";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  commit,
  encodeBase64,
  encodeEntry,
  encodeHex,
  formatCheckpoint,
  consistencyProof,
  inclusionProof,
  jcsBytes,
  leafHash,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "../../../packages/proof/dist/index.js";

const output = resolve(process.cwd(), "spec/vectors");
const logId = "vector-audit";
const origin = `proof.driped.in/audit/${logId}`;
const encoder = new TextEncoder();
const logName = origin;
const seed = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const logKey = verifierKeyForSeed(logName, seed);
const event = {
  id: "00000000-0000-4000-8000-000000000001",
  actor: "vector-service",
  action: "read",
  resource: "record/7",
  ts: 1_700_000_000_000,
  source: "vector",
  seq: 1
};
const salt = new Uint8Array(32).fill(7);
const { c } = commit(event, salt);
const entryBytes = encodeEntry({ v: 1, kind: "audit.event", t: Math.floor(event.ts / 1000), c });
const leaf = leafHash(entryBytes);
const root = rootFromLeaves([entryBytes]);
const body = formatCheckpoint({ origin, size: 1n, root, extensions: [] });
const checkpoint = signNote(body, logName, seed);
const receipt = {
  v: 1,
  origin,
  index: 0,
  entry: encodeBase64(entryBytes),
  checkpoint,
  proof: inclusionProof(0, 1, () => leaf).map(encodeBase64)
};
const logKeyText = logKey;
const emptyConsistency = consistencyProof(0n, 1n, (index) =>
  index === 0n ? leaf : new Uint8Array(32)
);

function archive(mode, eventFile) {
  const files = {
    "VERIFY.md": encoder.encode(
      `Verify this vector with driped-verify audit <bundle.zip> --log-key ${logKeyText}.\n`
    ),
    "events/000000.json": jcsBytes([eventFile]),
    "receipts/000000.json": jcsBytes([receipt]),
    "consistency.json": jcsBytes({
      checkpoint,
      fromSize: 0,
      fromRoot: encodeBase64(rootFromLeaves([])),
      proof: emptyConsistency.map(encodeBase64),
      paths: [{ size: 1, root: encodeBase64(root), proof: [] }]
    })
  };
  const manifest = {
    v: 1,
    logId,
    origin,
    mode,
    files: Object.fromEntries(
      Object.entries(files)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([path, bytes]) => [path, encodeHex(sha256(bytes))])
    )
  };
  files["manifest.json"] = jcsBytes(manifest);
  return zipSync(files, { level: 6 });
}

const validHosted = archive("hosted", { id: event.id, event, salt: encodeHex(salt) });
const validCommit = archive("commit", {
  id: event.id,
  c,
  t: event.ts,
  source: event.source,
  seq: event.seq
});
const tamperedHosted = archive("hosted", {
  id: event.id,
  event: { ...event, resource: "tampered" },
  salt: encodeHex(salt)
});
const tamperedCommit = archive("commit", {
  id: event.id,
  c: "0".repeat(64),
  t: event.ts,
  source: event.source,
  seq: event.seq
});

await Promise.all([
  writeFile(resolve(output, "audit-hosted.zip"), validHosted),
  writeFile(resolve(output, "audit-commit-only.zip"), validCommit),
  writeFile(resolve(output, "audit-hosted-tampered.zip"), tamperedHosted),
  writeFile(resolve(output, "audit-commit-tampered.zip"), tamperedCommit),
  writeFile(
    resolve(output, "audit-vectors.json"),
    `${JSON.stringify({ logId, origin, logKey: logKeyText, c }, null, 2)}\n`
  )
]);
