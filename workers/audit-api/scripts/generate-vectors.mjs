import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import process from "node:process";
import { TextDecoder, TextEncoder } from "node:util";
import { zipSync } from "fflate";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  commit,
  encodeBase64,
  encodeEntry,
  encodeHex,
  formatCheckpoint,
  jcsBytes,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "../../../packages/proof/dist/index.js";

const output = resolve(process.cwd(), "spec/vectors");
const logId = "vector-audit";
const origin = `proof.driped.in/audit/${logId}`;
const encoder = new TextEncoder();
const seed = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const logKey = verifierKeyForSeed(origin, seed);
const events = [
  {
    id: "00000000-0000-4000-8000-000000000001",
    actor: "vector-service",
    action: "read",
    resource: "record/7",
    ts: 1_700_000_000_000,
    source: "vector",
    seq: 1
  },
  {
    id: "00000000-0000-4000-8000-000000000002",
    actor: "vector-service",
    action: "update",
    resource: "record/8",
    ts: 1_700_000_001_000,
    source: "vector",
    seq: 2
  }
];
const salts = events.map((_, index) => new Uint8Array(32).fill(index + 7));
const commitments = events.map((event, index) => commit(event, salts[index] ?? new Uint8Array()).c);
const entries = events.map((event, index) => ({
  index,
  t: Math.floor(event.ts / 1000),
  c: commitments[index]
}));
const encodedEntries = entries.map((entry) =>
  encodeEntry({ v: 1, kind: "audit.event", t: entry.t, c: entry.c })
);
const root = rootFromLeaves(encodedEntries);
const checkpoint = signNote(
  formatCheckpoint({ origin, size: BigInt(entries.length), root, extensions: [] }),
  origin,
  seed
);
const verifierKey = logKey;

function jsonl(values) {
  return encoder.encode(
    values.map((value) => `${new TextDecoder().decode(jcsBytes(value))}\n`).join("")
  );
}

function archive(
  mode,
  records,
  entryValues = entries,
  checkpointValue = checkpoint,
  checkpointRoot = encodeBase64(root),
  checkpointSize = entries.length,
  from = null,
  to = null
) {
  const files = {
    "entries.jsonl": jsonl(entryValues),
    "VERIFY.md": encoder.encode(
      `Verify this bundle with driped-verify audit <bundle.zip> --log-key ${verifierKey}.\n`
    )
  };
  for (let offset = 0, part = 0; offset < records.length; offset += 400, part += 1) {
    files[`parts/part-${part}.jsonl`] = jsonl(records.slice(offset, offset + 400));
  }
  if (records.length === 0) files["parts/part-0.jsonl"] = new Uint8Array();
  const hashes = Object.fromEntries(
    Object.entries(files)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([path, bytes]) => [path, encodeHex(sha256(bytes))])
  );
  const manifest = {
    format: "driped-audit-export-v2",
    logId,
    mode,
    from,
    to,
    origin,
    checkpoint: checkpointValue,
    checkpointSize,
    checkpointRoot,
    verifierKey,
    consistency: { fromSize: 0, proof: [] },
    files: hashes
  };
  files["manifest.json"] = jcsBytes(manifest);
  return zipSync(files, { level: 6, mtime: new Date("2026-11-29T05:25:52Z") });
}

const hostedRecords = events.map((event, index) => ({
  index,
  event,
  salt: encodeHex(salts[index] ?? new Uint8Array())
}));
const commitRecords = events.map((_, index) => ({ index }));
const erasedRecords = hostedRecords.map((record, index) =>
  index === 0 ? { index, erased: true } : record
);
const changedEvent = hostedRecords.map((record, index) =>
  index === 0 ? { ...record, event: { ...record.event, resource: "tampered" } } : record
);
const droppedEvent = hostedRecords.slice(1);
const changedEntries = entries.map((entry, index) =>
  index === 0 ? { ...entry, c: "0".repeat(64) } : entry
);
const wrongRoot = encodeBase64(new Uint8Array(32).fill(9));
const largeEntries = Array.from({ length: 1000 }, (_, index) => ({
  index,
  t: 1_700_000_000 + index,
  c: index.toString(16).padStart(64, "0")
}));
const largeRoot = rootFromLeaves(
  largeEntries.map((entry) => encodeEntry({ v: 1, kind: "audit.event", t: entry.t, c: entry.c }))
);
const largeCheckpoint = signNote(
  formatCheckpoint({
    origin,
    size: BigInt(largeEntries.length),
    root: largeRoot,
    extensions: []
  }),
  origin,
  seed
);
const largeRecords = largeEntries.map((entry) => ({ index: entry.index }));
const snapshotEntries = entries.slice(0, 1);
const snapshotRoot = rootFromLeaves(encodedEntries.slice(0, 1));
const snapshotCheckpoint = signNote(
  formatCheckpoint({ origin, size: 1n, root: snapshotRoot, extensions: [] }),
  origin,
  seed
);
const snapshotRecords = [
  { index: 0, event: events[0], salt: encodeHex(salts[0] ?? new Uint8Array()) }
];
const floatEvent = {
  id: "00000000-0000-4000-8000-000000000003",
  actor: "vector-service",
  action: "read",
  resource: "record/9",
  ts: 1_700_000_002_000,
  meta: {
    ratio: 1.5e-6,
    wide: Number("100000000000000000000"),
    rounded: Number("12345678901234567890")
  }
};
const floatSalt = new Uint8Array(32).fill(17);
const floatCommitment = commit(floatEvent, floatSalt).c;
const floatEntry = {
  index: 0,
  t: Math.floor(floatEvent.ts / 1000),
  c: floatCommitment
};
const floatEncodedEntry = encodeEntry({
  v: 1,
  kind: "audit.event",
  t: floatEntry.t,
  c: floatEntry.c
});
const floatRoot = rootFromLeaves([floatEncodedEntry]);
const floatCheckpoint = signNote(
  formatCheckpoint({ origin, size: 1n, root: floatRoot, extensions: [] }),
  origin,
  seed
);
const floatRecords = [{ index: 0, event: floatEvent, salt: encodeHex(floatSalt) }];

await Promise.all([
  writeFile(resolve(output, "audit-hosted.zip"), archive("hosted", hostedRecords)),
  writeFile(
    resolve(output, "audit-hosted-float.zip"),
    archive("hosted", floatRecords, [floatEntry], floatCheckpoint, encodeBase64(floatRoot), 1)
  ),
  writeFile(
    resolve(output, "audit-export-snapshot.zip"),
    archive(
      "hosted",
      snapshotRecords,
      snapshotEntries,
      snapshotCheckpoint,
      encodeBase64(snapshotRoot),
      1,
      null,
      snapshotEntries[0].t * 1000
    )
  ),
  writeFile(resolve(output, "audit-commit-only.zip"), archive("commit", commitRecords)),
  writeFile(resolve(output, "audit-hosted-erased.zip"), archive("hosted", erasedRecords)),
  writeFile(resolve(output, "audit-hosted-tampered.zip"), archive("hosted", changedEvent)),
  writeFile(
    resolve(output, "audit-commit-tampered.zip"),
    archive("commit", commitRecords, entries, checkpoint, wrongRoot)
  ),
  writeFile(
    resolve(output, "audit-1000-commit-only.zip"),
    archive(
      "commit",
      largeRecords,
      largeEntries,
      largeCheckpoint,
      encodeBase64(largeRoot),
      largeEntries.length
    )
  ),
  writeFile(resolve(output, "audit-hosted-tampered-event.zip"), archive("hosted", changedEvent)),
  writeFile(
    resolve(output, "audit-hosted-tampered-dropped-event.zip"),
    archive("hosted", droppedEvent)
  ),
  writeFile(
    resolve(output, "audit-hosted-tampered-entry.zip"),
    archive("hosted", hostedRecords, changedEntries)
  ),
  writeFile(
    resolve(output, "audit-hosted-tampered-dropped-entry.zip"),
    archive(
      "hosted",
      hostedRecords,
      entries.slice(0, 1),
      checkpoint,
      encodeBase64(root),
      entries.length
    )
  ),
  writeFile(
    resolve(output, "audit-hosted-tampered-root.zip"),
    archive("hosted", hostedRecords, entries, checkpoint, wrongRoot, entries.length)
  ),
  writeFile(
    resolve(output, "audit-vectors.json"),
    `${JSON.stringify({ logId, origin, logKey, c: commitments[0] }, null, 2)}\n`
  )
]);
