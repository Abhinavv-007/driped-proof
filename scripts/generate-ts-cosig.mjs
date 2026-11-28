import { writeFile } from "node:fs/promises";
import process from "node:process";
import { TextEncoder } from "node:util";
import {
  cosignCheckpoint,
  encodeBase64,
  formatCheckpoint,
  rootFromLeaves,
  signNote,
  verifierKeyForCosignerSeed,
  verifierKeyForSeed
} from "../packages/proof/dist/index.js";

const outputPath = process.argv[2];
if (outputPath === undefined) {
  process.stderr.write("Usage: node scripts/generate-ts-cosig.mjs <output.json>\n");
  process.exitCode = 2;
} else {
  const logName = "typescript/log";
  const cosignerName = "typescript/witness";
  const logSeed = new Uint8Array(32).fill(0x31);
  const cosignerSeed = new Uint8Array(32).fill(0x62);
  const entries = [new TextEncoder().encode("entry one"), new TextEncoder().encode("entry two")];
  const body = formatCheckpoint({
    origin: "typescript/cosig",
    size: BigInt(entries.length),
    root: rootFromLeaves(entries),
    extensions: []
  });
  const signed = signNote(body, logName, logSeed);
  const separator = signed.indexOf("\n\n");
  if (separator < 0) throw new Error("Signed note has no signature separator");
  const logSignature = signed.slice(separator + 2).trimEnd();
  const cosignature = cosignCheckpoint(body, cosignerName, cosignerSeed, 1_700_000_000);
  const signedNote = `${signed.slice(0, separator + 2)}${logSignature}\n— ${cosignerName} ${encodeBase64(cosignature)}\n`;
  const vector = {
    signedNote,
    logVerifierKey: verifierKeyForSeed(logName, logSeed),
    cosignerVerifierKey: verifierKeyForCosignerSeed(cosignerName, cosignerSeed)
  };
  await writeFile(outputPath, `${JSON.stringify(vector, null, 2)}\n`);
}
