import { Buffer } from "node:buffer";
import { readFile, writeFile } from "node:fs/promises";
import { URL } from "node:url";
import {
  cosignCheckpoint,
  encodeBase64,
  encodeEntry,
  formatCheckpoint,
  leafHash,
  signNote,
  verifyReceipt,
  verifierKeyForCosignerSeed,
  verifierKeyForSeed
} from "../../packages/proof/dist/index.js";

const path = new URL("../vectors/rights.json", import.meta.url);
const vectors = JSON.parse(await readFile(path, "utf8"));
const origin = "proof.driped.in/rights";
const logName = origin;
const logSeed = new Uint8Array(32).fill(23);
const witnessSeeds = [31, 32, 33].map((value) => new Uint8Array(32).fill(value));
const witnessNames = ["witness-one.driped.in", "witness-two.driped.in", "witness-three.driped.in"];
const witnessKeys = witnessSeeds.map((seed, index) =>
  verifierKeyForCosignerSeed(witnessNames[index], seed)
);
const logKey = verifierKeyForSeed(logName, logSeed);
const encodedEntry = encodeEntry({
  v: 1,
  kind: "rights.sent",
  t: 1_800_000_000,
  c: "11".repeat(32)
});
const body = formatCheckpoint({
  origin,
  size: 1n,
  root: leafHash(encodedEntry),
  extensions: []
});

function checkpointWithWitnesses(seeds) {
  const signed = signNote(body, logName, logSeed);
  const signatures = seeds.map((seedIndex) => {
    const seed = witnessSeeds[seedIndex];
    const name = witnessNames[seedIndex];
    if (seed === undefined || name === undefined) throw new Error("Invalid witness fixture");
    const payload = cosignCheckpoint(body, name, seed, 1_800_000_000);
    return `— ${name} ${encodeBase64(payload)}`;
  });
  return signatures.length === 0 ? signed : `${signed.slice(0, -1)}\n${signatures.join("\n")}\n`;
}

function receipt(checkpoint) {
  return {
    v: 1,
    origin,
    index: 0,
    entry: encodeBase64(encodedEntry),
    checkpoint,
    proof: []
  };
}

const oneWitness = receipt(checkpointWithWitnesses([0]));
const twoWitnesses = receipt(checkpointWithWitnesses([0, 1]));
const badSignature = { ...oneWitness };
const signatureLine = badSignature.checkpoint
  .split("\n")
  .findIndex((line) => line.startsWith("— "));
const noteLines = badSignature.checkpoint.split("\n");
const signature = noteLines[signatureLine] ?? "";
const encodedSignature = signature.split(" ").at(-1) ?? "";
const signatureBytes = Buffer.from(encodedSignature, "base64");
signatureBytes[5] = (signatureBytes[5] ?? 0) ^ 1;
noteLines[signatureLine] = `— ${logName} ${Buffer.from(signatureBytes).toString("base64")}`;
badSignature.checkpoint = noteLines.join("\n");

function expectedFor(value, overrides = {}) {
  const result = verifyReceipt(value, [logKey], {
    cosignerKeys: witnessKeys,
    now: 1_900_000_000
  });
  return {
    ok: result.ok,
    ...(result.ok
      ? {
          final: result.cosigners.length >= 2,
          cosignatures: result.cosigners.length
        }
      : {}),
    ...overrides
  };
}

vectors.receiptVectors = {
  validTwoOfThree: {
    receipt: twoWitnesses,
    logKey,
    witnessKeys,
    expected: expectedFor(twoWitnesses)
  },
  badSignature: {
    receipt: badSignature,
    logKey,
    witnessKeys,
    expected: expectedFor(badSignature, { signature: false })
  },
  wrongOrigin: {
    receipt: { ...oneWitness, origin: "proof.driped.in/ballot" },
    logKey,
    witnessKeys,
    expected: expectedFor({ ...oneWitness, origin: "proof.driped.in/ballot" }, { origin: false })
  },
  badInclusionPath: {
    receipt: { ...oneWitness, proof: [encodeBase64(new Uint8Array(32))] },
    logKey,
    witnessKeys,
    expected: expectedFor(
      { ...oneWitness, proof: [encodeBase64(new Uint8Array(32))] },
      { inclusion: false }
    )
  },
  oneOfThreeCosignatures: {
    receipt: oneWitness,
    logKey,
    witnessKeys,
    expected: expectedFor(oneWitness)
  }
};

await writeFile(path, `${JSON.stringify(vectors, null, 2)}\n`);
