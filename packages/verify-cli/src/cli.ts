import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { verifyAuditBundleFile } from "./audit.js";
import {
  consistencyProofFromTiles,
  decodeEntry,
  encodeBase64,
  entryBundlePath,
  inclusionProofFromTiles,
  parseEntryBundle,
  verifyCheckpoint,
  verifyConsistency,
  verifyInclusion,
  verifyReceipt,
  leafHash,
  type TileReader
} from "@driped/proof";

const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 15_000;

interface ParsedArguments {
  positionals: string[];
  values: Record<string, string | string[] | boolean | undefined>;
}

function parse(argv: string[]): ParsedArguments {
  const result = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      key: { type: "string", multiple: true },
      "log-key": { type: "string" },
      cosigner: { type: "string", multiple: true },
      "min-cosigners": { type: "string" },
      base: { type: "string" },
      index: { type: "string" },
      old: { type: "string" },
      origin: { type: "string" },
      commitment: { type: "string" },
      help: { type: "boolean" }
    }
  });
  return { positionals: result.positionals, values: result.values };
}

function list(value: string | string[] | boolean | undefined): string[] {
  if (value === undefined || typeof value === "boolean") return [];
  return Array.isArray(value) ? value : [value];
}

function required(value: string | undefined, name: string): string {
  if (value === undefined || value.length === 0) throw new Error(`Missing required --${name}`);
  return value;
}

function allowedUrl(value: string | URL, base?: URL): URL {
  let url: URL;
  try {
    url = value instanceof URL ? value : new URL(value, base);
  } catch {
    throw new Error("Invalid URL");
  }
  const allowed =
    url.protocol === "https:" ||
    (url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1"));
  if (!allowed) throw new Error("Only HTTPS URLs (or localhost HTTP) are allowed");
  return url;
}

async function fetchBytes(input: string | URL, base?: URL): Promise<Uint8Array> {
  let url: URL;
  if (base === undefined) {
    url = allowedUrl(input);
  } else {
    const basePath = base.pathname.endsWith("/") ? base.pathname : `${base.pathname}/`;
    const baseDirectory = new URL(basePath, base.origin);
    url = allowedUrl(input, baseDirectory);
    for (const [key, value] of base.searchParams) url.searchParams.append(key, value);
  }
  const response = await fetch(url, {
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    redirect: "error"
  });
  if (!response.ok) throw new Error(`Fetch failed: ${response.status} ${response.statusText}`);
  const declaredLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    await response.body?.cancel();
    throw new Error("Response body exceeds 8 MiB");
  }
  const stream = response.body;
  if (stream === null) return new Uint8Array();
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new Error("Response body exceeds 8 MiB");
    }
    chunks.push(value);
  }
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}

function decodeText(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("Response is not valid UTF-8");
  }
}

async function readInput(source: string): Promise<string> {
  if (/^https?:\/\//i.test(source)) return decodeText(await fetchBytes(source));
  return readFile(source, "utf8");
}

function minimumCosigners(values: ParsedArguments["values"]): number {
  const raw = values["min-cosigners"];
  const minimum = raw === undefined || typeof raw !== "string" ? 0 : Number(raw);
  if (!Number.isSafeInteger(minimum) || minimum < 0) {
    throw new Error("--min-cosigners must be a non-negative integer");
  }
  return minimum;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

const HELP = `driped-verify commands:
  checkpoint <file|https-url> --key <vkey> [--cosigner <vkey> --min-cosigners N]
  receipt <receipt.json> --key <vkey> [--origin ORIGIN] [--commitment HEX]
  tile-inclusion --base <https-url|localhost-url> --index N --key <vkey>
  consistency --base <https-url|localhost-url> --old <signed-checkpoint-file> --key <vkey>
  --help`;

async function checkpointCommand(
  source: string,
  keys: string[],
  cosigners: string[],
  minimum: number
): Promise<void> {
  const signed = await readInput(source);
  const verified = verifyCheckpoint(signed, keys, cosigners);
  if (verified.cosigners.length < minimum)
    throw new Error("Checkpoint does not have enough trusted cosignatures");
  process.stdout.write(
    `OK ${verified.checkpoint.origin} size=${verified.checkpoint.size} root=${encodeBase64(verified.checkpoint.root)}\n`
  );
}

async function receiptCommand(
  path: string,
  keys: string[],
  cosigners: string[],
  minimum: number,
  expectedOrigin?: string,
  expectedCommitment?: string
): Promise<void> {
  const text = await readFile(path, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error("Receipt file is not valid JSON");
  }
  const receipt =
    isPlainObject(parsed) &&
    Object.keys(parsed).sort().join(",") === "election,receipt,tracker,v" &&
    parsed.v === 1 &&
    isPlainObject(parsed.receipt)
      ? parsed.receipt
      : parsed;
  const result = verifyReceipt(receipt, keys, {
    cosignerKeys: cosigners,
    minCosigners: minimum,
    ...(expectedOrigin === undefined ? {} : { expectedOrigin }),
    ...(expectedCommitment === undefined ? {} : { expectedCommitment })
  });
  if (!result.ok) throw new Error(result.reason);
  process.stdout.write(
    `OK receipt verified kind=${result.entry.kind} t=${result.entry.t} c=${result.entry.c}\n`
  );
}

function makeTileReader(base: URL): TileReader {
  return {
    async readTiles(paths) {
      return Promise.all(paths.map((path) => fetchBytes(path, base)));
    }
  };
}

async function fetchCheckpoint(base: URL, keys: string[]) {
  const signed = decodeText(await fetchBytes("checkpoint", base));
  return verifyCheckpoint(signed, keys);
}

function entryBundleWidth(size: bigint, tileIndex: bigint): number {
  const full = size / 256n;
  const partial = Number(size % 256n);
  if (tileIndex < full) return 256;
  if (tileIndex === full && partial > 0) return partial;
  throw new Error("Entry bundle path is unavailable");
}

async function tileInclusionCommand(
  baseValue: string,
  indexText: string,
  keys: string[]
): Promise<void> {
  const base = allowedUrl(baseValue);
  const verified = await fetchCheckpoint(base, keys);
  const checkpoint = verified.checkpoint;
  if (!/^(0|[1-9][0-9]*)$/.test(indexText))
    throw new Error("Index must be canonical non-negative decimal");
  const index = BigInt(indexText);
  if (index >= checkpoint.size) throw new Error("Index is outside checkpoint tree");
  const bundleTileIndex = index / 256n;
  const width = entryBundleWidth(checkpoint.size, bundleTileIndex);
  const bundlePath = entryBundlePath(bundleTileIndex, width < 256 ? width : undefined);
  const bundle = parseEntryBundle(await fetchBytes(bundlePath, base), width);
  const entryBytes = bundle[Number(index % 256n)];
  if (entryBytes === undefined) throw new Error("Entry bundle did not contain the requested index");
  const entry = decodeEntry(entryBytes);
  const proof = await inclusionProofFromTiles(index, checkpoint.size, makeTileReader(base));
  if (!verifyInclusion(leafHash(entryBytes), index, checkpoint.size, proof, checkpoint.root)) {
    throw new Error("Tile inclusion proof does not verify");
  }
  process.stdout.write(
    `OK ${checkpoint.origin} index=${index} size=${checkpoint.size} kind=${entry.kind} t=${entry.t} c=${entry.c}\n`
  );
}

async function consistencyCommand(
  baseValue: string,
  oldPath: string,
  keys: string[]
): Promise<void> {
  const base = allowedUrl(baseValue);
  const oldCheckpoint = verifyCheckpoint(await readFile(oldPath, "utf8"), keys).checkpoint;
  const current = await fetchCheckpoint(base, keys);
  if (current.checkpoint.origin !== oldCheckpoint.origin)
    throw new Error("Checkpoint origins do not match");
  if (oldCheckpoint.size > current.checkpoint.size)
    throw new Error("Old checkpoint is newer than the current checkpoint");
  const proof = await consistencyProofFromTiles(
    oldCheckpoint.size,
    current.checkpoint.size,
    makeTileReader(base)
  );
  if (
    !verifyConsistency(
      oldCheckpoint.size,
      current.checkpoint.size,
      oldCheckpoint.root,
      current.checkpoint.root,
      proof
    )
  ) {
    throw new Error("Checkpoint consistency proof does not verify");
  }
  process.stdout.write(
    `OK consistency ${oldCheckpoint.size} -> ${current.checkpoint.size} origin=${current.checkpoint.origin}\n`
  );
}

/** Run the `driped-verify` command line interface. */
export async function runCli(argv: string[]): Promise<number> {
  try {
    if (argv[0] === "--help" || argv[0] === "-h") {
      process.stdout.write(`${HELP}\n`);
      return 0;
    }
    const [command, ...args] = argv;
    const { positionals, values } = parse(args);
    if (values.help === true) {
      process.stdout.write(`${HELP}\n`);
      return 0;
    }
    const keys = list(values.key);
    const cosigners = list(values.cosigner);
    const minimum = minimumCosigners(values);
    if (command === "checkpoint") {
      if (positionals.length !== 1)
        throw new Error("Usage: driped-verify checkpoint <file|url> --key <vkey>");
      if (keys.length === 0) throw new Error("At least one --key is required");
      await checkpointCommand(positionals[0] ?? "", keys, cosigners, minimum);
    } else if (command === "receipt") {
      if (positionals.length !== 1)
        throw new Error("Usage: driped-verify receipt <receipt.json> --key <vkey>");
      if (keys.length === 0) throw new Error("At least one --key is required");
      await receiptCommand(
        positionals[0] ?? "",
        keys,
        cosigners,
        minimum,
        typeof values.origin === "string" ? values.origin : undefined,
        typeof values.commitment === "string" ? values.commitment : undefined
      );
    } else if (command === "tile-inclusion") {
      if (positionals.length !== 0)
        throw new Error("Usage: driped-verify tile-inclusion --base <url> --index N --key <vkey>");
      if (keys.length === 0) throw new Error("At least one --key is required");
      await tileInclusionCommand(
        required(list(values.base)[0], "base"),
        required(list(values.index)[0], "index"),
        keys
      );
    } else if (command === "consistency") {
      if (positionals.length !== 0)
        throw new Error(
          "Usage: driped-verify consistency --base <url> --old <checkpoint> --key <vkey>"
        );
      if (keys.length === 0) throw new Error("At least one --key is required");
      await consistencyCommand(
        required(list(values.base)[0], "base"),
        required(list(values.old)[0], "old"),
        keys
      );
    } else if (command === "audit") {
      if (positionals.length !== 1)
        throw new Error("Usage: driped-verify audit <bundle.zip> --log-key <vkey>");
      await verifyAuditBundleFile(
        positionals[0] ?? "",
        required(typeof values["log-key"] === "string" ? values["log-key"] : undefined, "log-key")
      );
    } else {
      throw new Error(
        "Expected checkpoint, receipt, consistency, tile-inclusion, or audit command"
      );
    }
    return 0;
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "Verification failed"}\n`);
    return 1;
  }
}
