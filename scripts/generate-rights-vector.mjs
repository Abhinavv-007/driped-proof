import { Buffer } from "node:buffer";
import { writeFile } from "node:fs/promises";
import { TextEncoder } from "node:util";
import { URL } from "node:url";
import {
  encodeBase64,
  formatCheckpoint,
  leafHash,
  signNote,
  verifierKeyForSeed
} from "../packages/proof/dist/index.js";
import { buildBoardPack, messageCommitment, rightsEntry } from "../packages/rights/dist/index.js";

const origin = "proof.driped.in/rights";
const seed = new Uint8Array(32).fill(42);
const raw = new TextEncoder().encode("From: principal@example.test\r\n\r\nAccess request.\r\n");
const salt = new Uint8Array(32).fill(17);
const commitment = messageCommitment(raw, salt);
const entry = rightsEntry("rights.sent", 1_800_000_000, commitment);
const checkpoint = signNote(
  formatCheckpoint({ origin, size: 1n, root: leafHash(entry), extensions: [] }),
  origin,
  seed
);
const receipt = {
  v: 1,
  origin,
  index: 0,
  entry: encodeBase64(entry),
  checkpoint,
  proof: []
};
const logKey = verifierKeyForSeed(origin, seed);
const pack = buildBoardPack({
  request: { id: "rights-vector-1", type: "access" },
  timeline: [{ event: "sent", at: 1_800_000_000 }],
  messages: [{ name: "Initial access request", raw, salt, receipt }],
  verifierKey: logKey
});
const vector = {
  version: 1,
  logKey,
  messageCommitment: commitment,
  packBase64: Buffer.from(pack).toString("base64")
};
await writeFile(
  new URL("../spec/vectors/rights.json", import.meta.url),
  `${JSON.stringify(vector, null, 2)}\n`
);
