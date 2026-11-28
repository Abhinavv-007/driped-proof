import {
  NOTE_SIGNATURE_TYPE,
  cosignCheckpoint,
  decodeBase64,
  decodeHex,
  encodeBase64,
  parseCheckpoint,
  parseSignedNote,
  parseVerifierKey,
  rootFromLeaves,
  verifierKeyForCosignerSeed,
  verifyCheckpoint,
  verifyConsistency
} from "@driped/proof";

export interface WitnessLog {
  origin: string;
  vkey: string;
}

export interface WitnessRecord {
  size: bigint;
  root: Uint8Array;
}

export interface WitnessStateStore {
  get(origin: string): Promise<WitnessRecord | undefined>;
  put(origin: string, record: WitnessRecord): Promise<void>;
}

export interface WitnessEnv {
  LOGS: string;
  WITNESS_SEED: string;
  WITNESS_NAME: string;
}

interface ParsedRequest {
  oldSize: bigint;
  proof: Uint8Array[];
  checkpoint: string;
}

function parseLogs(value: string): WitnessLog[] {
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed)) throw new Error("LOGS must be a JSON array");
  return parsed.map((item) => {
    if (
      item === null ||
      typeof item !== "object" ||
      typeof item.origin !== "string" ||
      typeof item.vkey !== "string"
    ) {
      throw new Error("Invalid LOGS entry");
    }
    const key = parseVerifierKey(item.vkey);
    if (key.signatureType !== NOTE_SIGNATURE_TYPE.ed25519) {
      throw new Error("LOGS verifier keys must use signature type 0x01");
    }
    return item as WitnessLog;
  });
}

function parseBody(body: string): ParsedRequest {
  const lines = body.split("\n");
  const first = /^old (0|[1-9][0-9]*)$/u.exec(lines[0] ?? "");
  const separator = lines.indexOf("", 1);
  if (first === null || separator < 1 || separator >= lines.length - 1) {
    throw new Error("Invalid witness request");
  }
  if (separator - 1 > 64) throw new Error("Witness request has too many proof hashes");
  const proof = lines.slice(1, separator).map(decodeBase64);
  if (proof.some((hash) => hash.length !== 32)) throw new Error("Invalid consistency proof");
  return {
    oldSize: BigInt(first[1] ?? "0"),
    proof,
    checkpoint: lines.slice(separator + 1).join("\n")
  };
}

export function checkpointOriginFromBody(body: string): string | null {
  try {
    return parseCheckpoint(parseBody(body).checkpoint).origin;
  } catch {
    return null;
  }
}

function response(
  message: string,
  status: number,
  contentType = "text/plain; charset=utf-8"
): Response {
  return new Response(message, { status, headers: { "content-type": contentType } });
}

export async function readBoundedBody(
  body: ReadableStream<Uint8Array> | null
): Promise<string | null> {
  const reader = body?.getReader();
  if (reader === undefined) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 65_536) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return "";
  }
}

export async function handleAddCheckpoint(
  request: Pick<Request, "url" | "method" | "headers" | "body">,
  env: WitnessEnv,
  store: WitnessStateStore,
  now = Math.floor(Date.now() / 1000)
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== "/add-checkpoint") return response("not found", 404);
  if (request.method !== "POST") return response("method not allowed", 405);
  const contentType = request.headers.get("content-type");
  if (contentType !== null && contentType.split(";", 1)[0]?.trim().toLowerCase() !== "text/plain") {
    return response("unsupported content type", 415);
  }
  const bodyText = await readBoundedBody(request.body);
  if (bodyText === null) return response("request body exceeds 64 KiB", 413);

  let parsed: ParsedRequest;
  try {
    parsed = parseBody(bodyText);
  } catch {
    return response("invalid request", 422);
  }

  let checkpoint;
  let logs: WitnessLog[];
  try {
    logs = parseLogs(env.LOGS);
    checkpoint = parseCheckpoint(parsed.checkpoint);
  } catch {
    return response("invalid checkpoint", 403);
  }
  const log = logs.find((candidate) => candidate.origin === checkpoint.origin);
  if (log === undefined) return response("unknown origin", 404);

  let verified;
  try {
    verified = verifyCheckpoint(parsed.checkpoint, [log.vkey], [], { now });
  } catch {
    return response("invalid checkpoint signature", 403);
  }
  if (verified.checkpoint.origin !== log.origin) {
    return response("invalid checkpoint signature", 403);
  }

  const previous = (await store.get(log.origin)) ?? {
    size: 0n,
    root: rootFromLeaves([])
  };
  if (parsed.oldSize !== previous.size) {
    return response(previous.size.toString(), 409, "text/x.tlog.size");
  }
  if (verified.checkpoint.size < previous.size) return response("checkpoint regression", 422);
  if (
    !verifyConsistency(
      previous.size,
      verified.checkpoint.size,
      previous.root,
      verified.checkpoint.root,
      parsed.proof
    )
  ) {
    return response("invalid consistency proof", 422);
  }

  const seed = decodeHex(env.WITNESS_SEED);
  if (seed.length !== 32 || env.WITNESS_NAME.length === 0) {
    return response("invalid witness configuration", 500);
  }
  let witnessKey: string;
  try {
    witnessKey = verifierKeyForCosignerSeed(env.WITNESS_NAME, seed);
  } catch {
    return response("invalid witness name", 500);
  }
  const name = parseVerifierKey(witnessKey).name;
  const payload = cosignCheckpoint(parseSignedNote(parsed.checkpoint).body, name, seed, now);
  await store.put(log.origin, {
    size: verified.checkpoint.size,
    root: verified.checkpoint.root
  });
  return response(`— ${name} ${encodeBase64(payload)}\n`, 200);
}

export function witnessVerifierKey(seedHex: string, name: string): string {
  const seed = decodeHex(seedHex);
  if (seed.length !== 32) throw new Error("WITNESS_SEED must be 32 bytes of hex");
  return verifierKeyForCosignerSeed(name, seed);
}
