import { randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import { readFile, rename, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { parseSignedNote } from "@driped/proof";
import type { WitnessEnv, WitnessRecord, WitnessStateStore } from "./protocol.js";
import { handleAddCheckpoint, witnessVerifierKey } from "./protocol.js";
import { withKeyedLock } from "./mutex.js";

type StateFile = Record<string, { size: string; root: string }>;

class FileStore implements WitnessStateStore {
  private readonly state: StateFile;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(
    private readonly filename: string,
    state: StateFile
  ) {
    this.state = state;
  }

  async get(origin: string): Promise<WitnessRecord | undefined> {
    const entry = this.state[origin];
    return entry === undefined
      ? undefined
      : { size: BigInt(entry.size), root: Uint8Array.from(Buffer.from(entry.root, "base64")) };
  }

  async put(origin: string, record: WitnessRecord): Promise<void> {
    this.state[origin] = {
      size: record.size.toString(),
      root: Buffer.from(record.root).toString("base64")
    };
    const snapshot = JSON.stringify(this.state);
    const write = this.writeQueue.then(async () => {
      const temporary = `${this.filename}.tmp.${process.pid}.${randomUUID()}`;
      await writeFile(temporary, snapshot, { mode: 0o600 });
      await rename(temporary, this.filename);
    });
    this.writeQueue = write.catch(() => {});
    await write;
  }
}

async function loadState(path: string): Promise<StateFile> {
  try {
    return JSON.parse(await readFile(path, "utf8")) as StateFile;
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return {};
    throw error;
  }
}

export function createWitnessNodeServer(
  config: WitnessEnv,
  state: WitnessStateStore,
  verifierKey = witnessVerifierKey(config.WITNESS_SEED, config.WITNESS_NAME)
): Server {
  return createServer(async (incoming, outgoing) => {
    try {
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      for await (const chunk of incoming) {
        const bytes = typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk;
        totalBytes += bytes.length;
        if (totalBytes > 65_536) {
          outgoing.writeHead(413);
          outgoing.end("request body exceeds 64 KiB");
          incoming.resume();
          return;
        }
        chunks.push(bytes);
      }
      const body = new Uint8Array(Buffer.concat(chunks));
      const method = incoming.method ?? "GET";
      const init: RequestInit = { method, headers: incoming.headers as HeadersInit };
      if (method !== "GET" && method !== "HEAD") init.body = body.buffer as ArrayBuffer;
      const request = new Request(
        `http://${incoming.headers.host ?? "127.0.0.1"}${incoming.url ?? "/"}`,
        init
      );
      let response: Response;
      const pathname = new URL(request.url).pathname;
      if (request.method === "GET" && pathname === "/") {
        response = new Response(verifierKey, {
          headers: { "content-type": "text/plain; charset=utf-8" }
        });
      } else if (pathname === "/add-checkpoint" && request.method !== "POST") {
        response = new Response("Method not allowed", { status: 405 });
      } else if (request.method === "POST" && pathname === "/add-checkpoint") {
        const requestBody = await request.clone().text();
        let origin = "invalid";
        try {
          const separator = requestBody.indexOf("\n\n");
          const checkpoint = parseSignedNote(requestBody.slice(separator + 2));
          origin = checkpoint.body.split("\n", 1)[0] ?? "invalid";
        } catch {
          origin = "invalid";
        }
        response = await withKeyedLock(origin, () => handleAddCheckpoint(request, config, state));
      } else {
        response = new Response("Not found", { status: 404 });
      }
      response.headers.forEach((value, key) => outgoing.setHeader(key, value));
      outgoing.writeHead(response.status);
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      outgoing.writeHead(500);
      outgoing.end("Internal error");
    }
  });
}

export async function startNodeRunner(): Promise<Server> {
  const port = Number(process.env.PORT ?? "8080");
  const seed = process.env.WITNESS_SEED ?? "";
  const name = process.env.WITNESS_NAME ?? "";
  const config: WitnessEnv = {
    LOGS: process.env.LOGS ?? "[]",
    WITNESS_SEED: seed,
    WITNESS_NAME: name
  };
  const statePath = resolve(
    process.env.WITNESS_STATE_FILE ?? process.env.WITNESS_STATE ?? "witness-state.json"
  );
  const state = new FileStore(statePath, await loadState(statePath));
  if (!Number.isInteger(port) || port < 1 || port > 65_535) throw new Error("Invalid PORT");
  const server = createWitnessNodeServer(config, state);
  return new Promise((resolveServer, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolveServer(server));
  });
}
