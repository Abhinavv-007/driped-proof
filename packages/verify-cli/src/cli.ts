#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  encodeBase64,
  entryBundlePathsForSize,
  entryBundlePath,
  inclusionProofFromTiles,
  parseEntryBundle,
  verifyCheckpoint,
  verifyInclusion,
  verifyReceipt,
  leafHash,
  type TileReader
} from "@driped/proof";

interface ParsedArguments {
  positionals: string[];
  values: Record<string, string | string[] | undefined>;
}

function parse(argv: string[]): ParsedArguments {
  const result = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      key: { type: "string", multiple: true },
      cosigner: { type: "string", multiple: true },
      "min-cosigners": { type: "string" },
      base: { type: "string" },
      index: { type: "string" }
    }
  });
  return { positionals: result.positionals, values: result.values };
}

function list(value: string | string[] | undefined): string[] {
  if (value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}

function required(value: string | undefined, name: string): string {
  if (value === undefined || value.length === 0) throw new Error(`Missing required --${name}`);
  return value;
}

async function readInput(source: string): Promise<string> {
  if (/^https?:\/\//i.test(source)) {
    const response = await fetch(source);
    if (!response.ok) throw new Error(`Fetch failed: ${response.status} ${response.statusText}`);
    return response.text();
  }
  return readFile(source, "utf8");
}

async function checkpointCommand(source: string, keys: string[], cosigners: string[], minimum: number): Promise<void> {
  const signed = await readInput(source);
  const verified = verifyCheckpoint(signed, keys, cosigners);
  if (verified.cosigners.length < minimum) throw new Error("Checkpoint does not have enough trusted cosignatures");
  process.stdout.write(
    `OK ${verified.checkpoint.origin} size=${verified.checkpoint.size} root=${encodeBase64(verified.checkpoint.root)}\n`
  );
}

async function receiptCommand(path: string, keys: string[], cosigners: string[], minimum: number): Promise<void> {
  const text = await readFile(path, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error("Receipt file is not valid JSON");
  }
  const result = verifyReceipt(parsed, keys, { cosignerKeys: cosigners, minCosigners: minimum });
  if (!result.ok) throw new Error(result.reason);
  process.stdout.write("OK receipt verified\n");
}

async function tileInclusionCommand(baseValue: string, indexText: string, keys: string[]): Promise<void> {
  const base = new URL(baseValue);
  const checkpointResponse = await fetch(new URL("checkpoint", base));
  if (!checkpointResponse.ok) throw new Error(`Checkpoint fetch failed: ${checkpointResponse.status}`);
  const signed = await checkpointResponse.text();
  const verified = verifyCheckpoint(signed, keys);
  const checkpoint = verified.checkpoint;
  if (!/^(0|[1-9][0-9]*)$/.test(indexText)) throw new Error("Index must be canonical non-negative decimal");
  const index = BigInt(indexText);
  if (index >= checkpoint.size) throw new Error("Index is outside checkpoint tree");
  const reader: TileReader = {
    async readTiles(paths) {
      const responses = await Promise.all(paths.map((path) => fetch(new URL(path, base))));
      const bodies: Uint8Array[] = [];
      for (const response of responses) {
        if (!response.ok) throw new Error(`Tile fetch failed: ${response.status}`);
        bodies.push(new Uint8Array(await response.arrayBuffer()));
      }
      return bodies;
    }
  };
  const bundleTileIndex = index / 256n;
  const bundlePaths = entryBundlePathsForSize(checkpoint.size);
  const partialWidth = Number(checkpoint.size % 256n);
  const bundlePath = entryBundlePath(
    bundleTileIndex,
    partialWidth > 0 && bundleTileIndex === checkpoint.size / 256n ? partialWidth : undefined
  );
  if (!bundlePaths.includes(bundlePath)) throw new Error("Entry bundle path is unavailable");
  const bundleResponse = await fetch(new URL(bundlePath, base));
  if (!bundleResponse.ok) throw new Error(`Entry bundle fetch failed: ${bundleResponse.status}`);
  const bundle = parseEntryBundle(new Uint8Array(await bundleResponse.arrayBuffer()));
  const entry = bundle[Number(index % 256n)];
  if (entry === undefined) throw new Error("Entry bundle did not contain the requested index");
  const proof = await inclusionProofFromTiles(index, checkpoint.size, reader);
  if (!verifyInclusion(leafHash(entry), index, checkpoint.size, proof, checkpoint.root)) {
    throw new Error("Tile inclusion proof does not verify");
  }
  process.stdout.write(`OK ${checkpoint.origin} index=${index} size=${checkpoint.size}\n`);
}

/** Run the `driped-verify` command line interface. */
export async function runCli(argv: string[]): Promise<number> {
  try {
    const [command, ...args] = argv;
    const { positionals, values } = parse(args);
    const keys = list(values.key);
    const cosigners = list(values.cosigner);
    const minimumText = values["min-cosigners"];
    const minimum = minimumText === undefined ? 0 : Number(minimumText);
    if (!Number.isSafeInteger(minimum) || minimum < 0) throw new Error("--min-cosigners must be a non-negative integer");
    if (command === "checkpoint") {
      if (positionals.length !== 1) throw new Error("Usage: driped-verify checkpoint <file|url> --key <vkey>");
      if (keys.length === 0) throw new Error("At least one --key is required");
      await checkpointCommand(positionals[0] ?? "", keys, cosigners, minimum);
    } else if (command === "receipt") {
      if (positionals.length !== 1) throw new Error("Usage: driped-verify receipt <receipt.json> --key <vkey>");
      if (keys.length === 0) throw new Error("At least one --key is required");
      await receiptCommand(positionals[0] ?? "", keys, cosigners, minimum);
    } else if (command === "tile-inclusion") {
      if (positionals.length !== 0) throw new Error("Usage: driped-verify tile-inclusion --base <url> --index N --key <vkey>");
      if (keys.length === 0) throw new Error("At least one --key is required");
      await tileInclusionCommand(
        required(list(values.base)[0], "base"),
        required(list(values.index)[0], "index"),
        keys
      );
    } else {
      throw new Error("Expected checkpoint, receipt, or tile-inclusion command");
    }
    return 0;
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "Verification failed"}\n`);
    return 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = await runCli(process.argv.slice(2));
}
