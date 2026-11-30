import { Buffer } from "node:buffer";
import { createServer } from "node:http";
import { resolve } from "node:path";
import process from "node:process";
import { URL, fileURLToPath } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const appRoot = fileURLToPath(new URL("..", import.meta.url));
const repoRoot = resolve(appRoot, "../..");
const apiPort = Number(process.env.PLAYWRIGHT_API_PORT ?? 8787);
const previewPort = Number(process.env.PLAYWRIGHT_PREVIEW_PORT ?? 4173);
const miniflare = new Miniflare(
  convertV4MiniflareOptions({
    rootPath: repoRoot,
    workers: [
      {
        name: "ballot-api",
        scriptPath: resolve(repoRoot, "workers/ballot-api/dist/worker-bundle/index.js"),
        modules: true,
        compatibilityDate: "2026-11-01",
        bindings: {
          ALLOWED_ORIGINS: `http://127.0.0.1:${previewPort}`,
          PUBLIC_BASE: "https://abhnv.in/glass-ballot",
          ENVIRONMENT: "test",
          TEST_PAGE_SIZE: "4"
        },
        durableObjects: {
          ROOMS: { className: "ElectionRoom", useSQLite: true }
        },
        serviceBindings: {
          PROOF: { name: "proof-core", entrypoint: "ProofCore" }
        }
      },
      {
        name: "proof-core",
        scriptPath: resolve(repoRoot, "workers/proof-core/dist/worker-bundle/index.js"),
        modules: true,
        compatibilityDate: "2026-11-01",
        bindings: {
          LOG_MASTER_SEED: "00".repeat(32),
          ROOT_SEED: "11".repeat(32),
          READ_TOKEN_KEY: "22".repeat(32),
          ENVIRONMENT: "test",
          CF_ACCOUNT_ID: "test-account",
          CF_ANALYTICS_TOKEN: "test-token",
          WITNESSES: "[]",
          WITNESS_THRESHOLD: "0"
        },
        r2Buckets: { TILES: "vote-app-e2e" },
        durableObjects: {
          SEQUENCER: { className: "Sequencer", useSQLite: true },
          REGISTRY: { className: "Registry", useSQLite: true }
        }
      }
    ]
  })
);

const api = await miniflare.getWorker("ballot-api");
const registry = await miniflare.getDurableObjectNamespace("REGISTRY", "proof-core");
const registryStub = registry.get(registry.idFromName("registry"));
await registryStub.setR2Budget({
  writesFrozen: false,
  readsFrozen: false,
  reasons: [],
  storageBytes: 0,
  classA: 0,
  classB: 0,
  checkedAt: Date.now()
});
const server = createServer((incoming, outgoing) => {
  void (async () => {
    try {
      const method = incoming.method ?? "GET";
      const headers = new globalThis.Headers();
      for (const [name, value] of Object.entries(incoming.headers)) {
        if (Array.isArray(value)) {
          for (const item of value) headers.append(name, item);
        } else if (value !== undefined) {
          headers.set(name, value);
        }
      }
      if (!headers.has("cf-connecting-ip")) {
        headers.set("cf-connecting-ip", incoming.socket.remoteAddress ?? "127.0.0.1");
      }
      const chunks = [];
      for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
      const body = Buffer.concat(chunks);
      const request = new globalThis.Request(`https://ballot.test${incoming.url ?? "/"}`, {
        method,
        headers,
        ...(body.length === 0 ? {} : { body, duplex: "half" })
      });
      const response = await api.fetch(request);
      outgoing.writeHead(response.status, Object.fromEntries(response.headers.entries()));
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch (error) {
      globalThis.console.error("Local ballot API harness failed", error);
      outgoing.writeHead(500, { "content-type": "application/json" });
      outgoing.end(JSON.stringify({ error: "internal_error" }));
    }
  })();
});

await new Promise((resolveListen, reject) => {
  server.once("error", reject);
  server.listen(apiPort, "127.0.0.1", resolveListen);
});
globalThis.console.log(`Local ballot API + Proof Core listening on http://127.0.0.1:${apiPort}`);

async function shutdown() {
  await new Promise((resolveClose) => server.close(resolveClose));
  await miniflare.dispose();
  process.exit(0);
}

process.once("SIGINT", () => void shutdown());
process.once("SIGTERM", () => void shutdown());
