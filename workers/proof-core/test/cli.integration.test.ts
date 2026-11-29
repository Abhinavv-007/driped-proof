import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { encodeEntry } from "@driped/proof";
import { runCli } from "../../../packages/verify-cli/src/cli.js";
import { verifierKeyForOrigin } from "../src/keys.js";

const masterSeed = "00".repeat(32);
const rootSeed = "11".repeat(32);
const readKey = "22".repeat(32);
const origin = "proof.driped.in/rights";

interface SequencerNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): {
    enqueue(origin: string, entries: Uint8Array[]): Promise<bigint[]>;
  };
}

interface RegistryNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): {
    setR2Budget(state: {
      writesFrozen: boolean;
      readsFrozen: boolean;
      reasons: string[];
      storageBytes: number;
      classA: number;
      classB: number;
      checkedAt: number;
    }): Promise<void>;
  };
}

interface TestBindings {
  TILES: {
    get(key: string): Promise<{ text(): Promise<string> } | null>;
  };
}

async function startProxy(mf: Miniflare): Promise<{ server: Server; base: string }> {
  const server = createServer(async (incoming, outgoing) => {
    try {
      const headers = new Headers(incoming.headers as HeadersInit);
      const method = incoming.method ?? "GET";
      const init: RequestInit = { method, headers };
      if (method !== "GET" && method !== "HEAD") {
        const chunks: Uint8Array[] = [];
        for await (const chunk of incoming) {
          chunks.push(typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk);
        }
        init.body = Buffer.concat(chunks);
      }
      const url = `http://${incoming.headers.host ?? "127.0.0.1"}${incoming.url ?? "/"}`;
      const response = await mf.dispatchFetch(url, init);
      response.headers.forEach((value, key) => outgoing.setHeader(key, value));
      outgoing.writeHead(response.status);
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      outgoing.writeHead(500);
      outgoing.end("Miniflare proxy error");
    }
  });
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address() as AddressInfo;
  return { server, base: `http://127.0.0.1:${address.port}` };
}

describe("CLI against a Miniflare-served proof-core Worker", () => {
  it("verifies inclusion and consistency proofs over the Worker's HTTP routes", async () => {
    const mf = new Miniflare(
      convertV4MiniflareOptions({
        name: "proof-core-cli-integration",
        scriptPath: resolve("dist/worker-bundle/index.js"),
        modules: true,
        compatibilityDate: "2026-08-22",
        bindings: {
          LOG_MASTER_SEED: masterSeed,
          ROOT_SEED: rootSeed,
          READ_TOKEN_KEY: readKey,
          CF_ACCOUNT_ID: "test-account-id",
          CF_ANALYTICS_TOKEN: "test-analytics-token",
          ENVIRONMENT: "development",
          WITNESSES: "[]"
        },
        r2Buckets: { TILES: "proof-core-cli-integration" },
        durableObjects: {
          SEQUENCER: { className: "Sequencer", useSQLite: true },
          REGISTRY: { className: "Registry", useSQLite: true }
        }
      })
    );
    const { server, base } = await startProxy(mf);
    const directory = await mkdtemp(join(tmpdir(), "driped-proof-worker-cli-"));
    try {
      const namespace = (await mf.getDurableObjectNamespace(
        "SEQUENCER"
      )) as unknown as SequencerNamespace;
      const registry = (await mf.getDurableObjectNamespace(
        "REGISTRY"
      )) as unknown as RegistryNamespace;
      await registry.get(registry.idFromName("registry")).setR2Budget({
        writesFrozen: false,
        readsFrozen: false,
        reasons: [],
        storageBytes: 0,
        classA: 0,
        classB: 0,
        checkedAt: Date.now()
      });
      const budgetResponse = await fetch(`${base}/v1/budget`);
      expect(budgetResponse.status).toBe(200);
      expect(await budgetResponse.json()).toMatchObject({
        writesFrozen: false,
        readsFrozen: false
      });
      const sequencer = namespace.get(namespace.idFromName(origin));
      await sequencer.enqueue(origin, [
        encodeEntry({ v: 1, kind: "integration.first", t: 10, c: "1".repeat(64) })
      ]);
      const bindings = (await mf.getBindings()) as unknown as TestBindings;
      const oldCheckpointObject = await bindings.TILES.get("rights/checkpoint");
      if (oldCheckpointObject === null) throw new Error("Miniflare checkpoint was not written");
      const oldCheckpointPath = join(directory, "old-checkpoint");
      await writeFile(oldCheckpointPath, await oldCheckpointObject.text());

      await sequencer.enqueue(origin, [
        encodeEntry({ v: 1, kind: "integration.second", t: 20, c: "2".repeat(64) })
      ]);
      const verifierKey = verifierKeyForOrigin(origin, {
        LOG_MASTER_SEED: masterSeed,
        ROOT_SEED: rootSeed
      });
      expect(
        await runCli([
          "tile-inclusion",
          "--base",
          `${base}/rights`,
          "--index",
          "1",
          "--key",
          verifierKey
        ])
      ).toBe(0);
      expect(
        await runCli([
          "consistency",
          "--base",
          `${base}/rights`,
          "--old",
          oldCheckpointPath,
          "--key",
          verifierKey
        ])
      ).toBe(0);
    } finally {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      await mf.dispose();
      await rm(directory, { recursive: true, force: true });
    }
  });
});
