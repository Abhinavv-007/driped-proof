import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildTileBytes,
  encodeBase64,
  encodeEntry,
  encodeEntryBundle,
  entryBundlePath,
  formatCheckpoint,
  inclusionProof,
  leafHash,
  rootFromLeaves,
  signNote,
  tilePath,
  verifierKeyForSeed
} from "@driped/proof";
import { runCli } from "../src/cli.js";

const seed = new Uint8Array(32).fill(0x43);
const verifierKey = verifierKeyForSeed("cli/log", seed);
let server: Server | undefined;
let directory: string | undefined;
let requestQueries: string[] = [];

async function startServer(
  routes: Map<string, Uint8Array | { status: number; location: string }>
): Promise<string> {
  server = createServer((request, response) => {
    const requestUrl = new URL(request.url ?? "/", "http://localhost");
    requestQueries.push(requestUrl.search);
    const pathname = requestUrl.pathname;
    const value = routes.get(pathname);
    if (value === undefined) {
      response.writeHead(404).end();
    } else if (value instanceof Uint8Array) {
      response.writeHead(200, { "content-length": value.length }).end(value);
    } else {
      response.writeHead(value.status, { location: value.location }).end();
    }
  });
  await new Promise<void>((resolve, reject) => {
    server?.once("error", reject);
    server?.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address() as AddressInfo;
  return `http://127.0.0.1:${address.port}/`;
}

async function prepareFixture(
  routes: Map<string, Uint8Array | { status: number; location: string }>
): Promise<{ base: string; receiptPath: string; oldPath: string; commitment: string }> {
  directory = await mkdtemp(join(tmpdir(), "driped-proof-cli-"));
  const base = await startServer(routes);
  const receiptPath = join(directory, "receipt.json");
  const oldPath = join(directory, "old-checkpoint");
  return { base, receiptPath, oldPath, commitment: "2".repeat(64) };
}

function responseRoutes(): {
  routes: Map<string, Uint8Array | { status: number; location: string }>;
  signedCheckpoint: string;
  oldCheckpoint: string;
  receipt: Record<string, unknown>;
  entries: Uint8Array[];
} {
  const entries = [
    encodeEntry({ v: 1, kind: "created", t: 100, c: "1".repeat(64) }),
    encodeEntry({ v: 1, kind: "updated", t: 200, c: "2".repeat(64) }),
    encodeEntry({ v: 1, kind: "deleted", t: 300, c: "3".repeat(64) }),
    encodeEntry({ v: 1, kind: "restored", t: 400, c: "4".repeat(64) })
  ];
  const origin = "cli/test";
  const root = rootFromLeaves(entries);
  const signedCheckpoint = signNote(
    formatCheckpoint({ origin, size: 4n, root, extensions: [] }),
    "cli/log",
    seed
  );
  const oldCheckpoint = signNote(
    formatCheckpoint({
      origin,
      size: 1n,
      root: rootFromLeaves(entries.slice(0, 1)),
      extensions: []
    }),
    "cli/log",
    seed
  );
  const proof = inclusionProof(1, entries.length, (index) =>
    leafHash(entries[index] ?? new Uint8Array())
  );
  const receipt = {
    v: 1,
    origin,
    index: 1,
    entry: encodeBase64(entries[1] ?? new Uint8Array()),
    checkpoint: signedCheckpoint,
    proof: proof.map(encodeBase64)
  };
  const hashes = entries.map(leafHash);
  const routes = new Map<string, Uint8Array | { status: number; location: string }>([
    ["/checkpoint", new TextEncoder().encode(signedCheckpoint)],
    ["/tile/0/000.p/4", buildTileBytes(hashes)],
    [`/${entryBundlePath(0n, 4)}`, encodeEntryBundle(entries)]
  ]);
  return { routes, signedCheckpoint, oldCheckpoint, receipt, entries };
}

afterEach(async () => {
  if (server !== undefined) {
    await new Promise<void>((resolve) => server?.close(() => resolve()));
    server = undefined;
  }
  if (directory !== undefined) {
    await rm(directory, { recursive: true, force: true });
    directory = undefined;
  }
  requestQueries = [];
  vi.restoreAllMocks();
});

describe("driped-verify commands", () => {
  it("prints help and exits successfully", async () => {
    const stdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    expect(await runCli(["--help"])).toBe(0);
    expect(stdout.mock.calls.join(" ")).toContain("consistency");
  });

  it("verifies a checkpoint fetched over localhost HTTP", async () => {
    const fixture = responseRoutes();
    const { base } = await prepareFixture(fixture.routes);
    const stdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    expect(
      await runCli(["checkpoint", new URL("checkpoint", base).href, "--key", verifierKey])
    ).toBe(0);
    expect(stdout.mock.calls.join(" ")).toContain("size=4");
  });

  it("rejects a checkpoint signed by an untrusted key", async () => {
    const fixture = responseRoutes();
    const { base } = await prepareFixture(fixture.routes);
    expect(
      await runCli([
        "checkpoint",
        new URL("checkpoint", base).href,
        "--key",
        verifierKeyForSeed("other", new Uint8Array(32).fill(2))
      ])
    ).toBe(1);
  });

  it("verifies a receipt and prints its entry fields", async () => {
    const fixture = responseRoutes();
    const { receiptPath } = await prepareFixture(fixture.routes);
    await writeFile(receiptPath, JSON.stringify(fixture.receipt));
    const stdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    expect(
      await runCli([
        "receipt",
        receiptPath,
        "--key",
        verifierKey,
        "--origin",
        "cli/test",
        "--commitment",
        "2".repeat(64)
      ])
    ).toBe(0);
    expect(stdout.mock.calls.join(" ")).toContain("kind=updated t=200");
  });

  it("verifies a versioned booth receipt file", async () => {
    const fixture = responseRoutes();
    const { receiptPath } = await prepareFixture(fixture.routes);
    await writeFile(
      receiptPath,
      JSON.stringify({
        v: 1,
        election: "cli-test",
        tracker: "ABCD",
        receipt: fixture.receipt
      })
    );
    const stdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    expect(
      await runCli([
        "receipt",
        receiptPath,
        "--key",
        verifierKey,
        "--origin",
        "cli/test",
        "--commitment",
        "2".repeat(64)
      ])
    ).toBe(0);
    expect(stdout.mock.calls.join(" ")).toContain("kind=updated t=200");
  });

  it("does not unwrap a booth receipt envelope with extra keys", async () => {
    const fixture = responseRoutes();
    const { receiptPath } = await prepareFixture(fixture.routes);
    await writeFile(
      receiptPath,
      JSON.stringify({
        v: 1,
        election: "cli-test",
        tracker: "ABCD",
        receipt: fixture.receipt,
        extra: true
      })
    );
    expect(await runCli(["receipt", receiptPath, "--key", verifierKey])).toBe(1);
  });

  it("rejects a receipt with the wrong expected origin", async () => {
    const fixture = responseRoutes();
    const { receiptPath } = await prepareFixture(fixture.routes);
    await writeFile(receiptPath, JSON.stringify(fixture.receipt));
    expect(await runCli(["receipt", receiptPath, "--key", verifierKey, "--origin", "other"])).toBe(
      1
    );
  });

  it("rejects a receipt with the wrong expected commitment", async () => {
    const fixture = responseRoutes();
    const { receiptPath } = await prepareFixture(fixture.routes);
    await writeFile(receiptPath, JSON.stringify(fixture.receipt));
    expect(
      await runCli(["receipt", receiptPath, "--key", verifierKey, "--commitment", "f".repeat(64)])
    ).toBe(1);
  });

  it("verifies tile inclusion and decodes the selected entry", async () => {
    const fixture = responseRoutes();
    const { base } = await prepareFixture(fixture.routes);
    const stdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    expect(
      await runCli(["tile-inclusion", "--base", base, "--index", "1", "--key", verifierKey])
    ).toBe(0);
    expect(stdout.mock.calls.join(" ")).toContain("kind=updated");
  });

  it("appends the base query suffix to every resource request", async () => {
    const fixture = responseRoutes();
    const { base } = await prepareFixture(fixture.routes);
    expect(
      await runCli([
        "tile-inclusion",
        "--base",
        `${base}?exp=1893456000&sig=token`,
        "--index",
        "1",
        "--key",
        verifierKey
      ])
    ).toBe(0);
    expect(requestQueries.length).toBeGreaterThanOrEqual(3);
    expect(requestQueries.every((query) => query === "?exp=1893456000&sig=token")).toBe(true);
  });

  it("rejects an out-of-range tile inclusion index", async () => {
    const fixture = responseRoutes();
    const { base } = await prepareFixture(fixture.routes);
    expect(
      await runCli(["tile-inclusion", "--base", base, "--index", "4", "--key", verifierKey])
    ).toBe(1);
  });

  it("verifies checkpoint consistency from tiles", async () => {
    const fixture = responseRoutes();
    const { base, oldPath } = await prepareFixture(fixture.routes);
    await writeFile(oldPath, fixture.oldCheckpoint);
    expect(
      await runCli(["consistency", "--base", base, "--old", oldPath, "--key", verifierKey])
    ).toBe(0);
  });

  it("rejects inconsistent checkpoint origins", async () => {
    const fixture = responseRoutes();
    const { base, oldPath } = await prepareFixture(fixture.routes);
    const wrongOrigin = signNote(
      formatCheckpoint({
        origin: "different/log",
        size: 1n,
        root: rootFromLeaves(fixture.entries.slice(0, 1)),
        extensions: []
      }),
      "cli/log",
      seed
    );
    await writeFile(oldPath, wrongOrigin);
    expect(
      await runCli(["consistency", "--base", base, "--old", oldPath, "--key", verifierKey])
    ).toBe(1);
  });

  it("rejects non-local HTTP URLs", async () => {
    expect(
      await runCli([
        "tile-inclusion",
        "--base",
        "http://example.com/",
        "--index",
        "0",
        "--key",
        verifierKey
      ])
    ).toBe(1);
  });

  it("does not follow redirects", async () => {
    const { routes } = responseRoutes();
    routes.set("/checkpoint", { status: 302, location: "https://example.com/checkpoint" });
    const { base } = await prepareFixture(routes);
    expect(
      await runCli(["checkpoint", new URL("checkpoint", base).href, "--key", verifierKey])
    ).toBe(1);
  });

  it("rejects responses larger than 8 MiB", async () => {
    const { routes } = responseRoutes();
    routes.set("/checkpoint", new Uint8Array(8 * 1024 * 1024 + 1));
    const { base } = await prepareFixture(routes);
    expect(
      await runCli(["checkpoint", new URL("checkpoint", base).href, "--key", verifierKey])
    ).toBe(1);
  });

  it("requires an HTTPS or localhost tile-server base", async () => {
    expect(
      await runCli([
        "consistency",
        "--base",
        "ftp://localhost/",
        "--old",
        "unused",
        "--key",
        verifierKey
      ])
    ).toBe(1);
  });

  it("uses an exact entry-bundle width for a partial tile", async () => {
    const fixture = responseRoutes();
    const entries = fixture.entries.slice(0, 3);
    const partial = buildTileBytes(entries.map(leafHash));
    const partialCheckpoint = signNote(
      formatCheckpoint({
        origin: "cli/test",
        size: 3n,
        root: rootFromLeaves(entries),
        extensions: []
      }),
      "cli/log",
      seed
    );
    fixture.routes.set("/checkpoint", new TextEncoder().encode(partialCheckpoint));
    fixture.routes.set(`/${tilePath(0, 0, 3)}`, partial);
    fixture.routes.set(
      `/${entryBundlePath(0n, 3)}`,
      encodeEntryBundle(fixture.entries.slice(0, 3))
    );
    const { base } = await prepareFixture(fixture.routes);
    expect(
      await runCli(["tile-inclusion", "--base", base, "--index", "2", "--key", verifierKey])
    ).toBe(0);
  });
});
