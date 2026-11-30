import { exports as workerExports, env as workerEnv } from "cloudflare:workers";
import { SELF } from "cloudflare:test";
import {
  buildTileBytes,
  decodeBase64,
  encodeEntry,
  encodeEntryBundle,
  entryBundlePath,
  leafHash,
  parseCheckpoint,
  tilePath,
  verifyCheckpoint,
  verifyConsistency,
  verifyReceipt,
  type Receipt
} from "@driped/proof";
import { describe, expect, it, vi } from "vitest";
import type { Env } from "../src/types.js";
import { originPath, originVisibility } from "../src/origins.js";

interface ProofCoreClient {
  append(origin: string, entries: Uint8Array[]): Promise<Receipt[]>;
  appendAsync(origin: string, entries: Uint8Array[]): Promise<string[]>;
  appendAsync(origin: string, entries: Uint8Array[]): Promise<string[]>;
  testAppendError(origin: string, entries: Uint8Array[]): Promise<string | null>;
  receipt(origin: string, index: number): Promise<Receipt>;
  consistency(origin: string, oldSize: bigint): Promise<{ checkpoint: string; proof: string[] }>;
  r2Budget(): Promise<{
    writesFrozen: boolean;
    readsFrozen: boolean;
    reasons: string[];
    storageBytes: number;
    classA: number;
    classB: number;
    checkedAt: number;
  }>;
  signReadUrl(origin: string, ttlSeconds: number): Promise<string>;
  verifierKey(origin: string): Promise<string>;
}

const proofCore = (workerExports as unknown as { ProofCore: ProofCoreClient }).ProofCore;
const env = workerEnv as unknown as Env;

async function snapshotR2(prefix: string): Promise<Map<string, Uint8Array>> {
  const snapshot = new Map<string, Uint8Array>();
  let cursor: string | undefined;
  do {
    const page =
      cursor === undefined
        ? await env.TILES.list({ prefix })
        : await env.TILES.list({ prefix, cursor });
    for (const object of page.objects) {
      const body = await env.TILES.get(object.key);
      if (body === null) throw new Error(`R2 object disappeared during snapshot: ${object.key}`);
      snapshot.set(object.key, new Uint8Array(await body.arrayBuffer()));
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor !== undefined);
  return snapshot;
}

function makeEntry(index: number): Uint8Array {
  return encodeEntry({
    v: 1,
    kind: "test.append",
    t: 1_700_000_000 + index,
    c: Math.abs(index + 1)
      .toString(16)
      .padStart(64, "0")
  });
}

function origin(id: string): string {
  return `proof.driped.in/ballot/${id}`;
}

describe("proof-core RPC and durable storage", () => {
  it("rejects host lookalikes in origin parsing and append RPC", async () => {
    for (const invalidOrigin of [
      "proofXdriped.in/audit/a",
      "proof.driped.inX/audit/a",
      "proof.driped.in/other/a",
      "proof.driped.in/app/Invalid",
      "proof.driped.in/app/invalid_id",
      "clex.in/chain"
    ]) {
      expect(() => originPath(invalidOrigin)).toThrow("Unsupported log origin");
      expect(await proofCore.testAppendError(invalidOrigin, [makeEntry(75)])).toBe(
        "Unsupported log origin"
      );
    }
  });

  it("accepts public app log origins with valid IDs", () => {
    const appOrigin = "proof.driped.in/app/clex-chain";
    expect(originPath(appOrigin)).toBe("app/clex-chain");
    expect(originVisibility(appOrigin)).toBe("public");
  });

  it("appends entries, returns verifiable receipts, and deduplicates", async () => {
    const logOrigin = origin("receipt-test");
    const entry = makeEntry(1);
    const [first] = await proofCore.append(logOrigin, [entry]);
    const tileKey = `ballot/receipt-test/${tilePath(0, 0, 1)}`;
    const firstTileObject = await env.TILES.get(tileKey);
    expect(firstTileObject).not.toBeNull();
    const firstTile = new Uint8Array(await firstTileObject!.arrayBuffer());
    const [duplicate] = await proofCore.append(logOrigin, [entry]);
    const repeatedTile = new Uint8Array(await (await env.TILES.get(tileKey))!.arrayBuffer());
    expect(first).toBeDefined();
    expect(duplicate?.index).toBe(first?.index);
    expect(repeatedTile).toEqual(firstTile);
    const verified = verifyReceipt(first, [await proofCore.verifierKey(logOrigin)]);
    expect(verified.ok).toBe(true);
    if (verified.ok) expect(verified.entry.kind).toBe("test.append");
  });

  it("stores and serves public app log tiles under the app origin", async () => {
    const logOrigin = "proof.driped.in/app/clex-chain";
    const entry = makeEntry(17);
    const [receipt] = await proofCore.append(logOrigin, [entry]);
    expect(receipt?.origin).toBe(logOrigin);

    const prefix = "app/clex-chain";
    const expectedTile = buildTileBytes([leafHash(entry)]);
    const expectedBundle = encodeEntryBundle([entry]);
    const tile = await env.TILES.get(`${prefix}/${tilePath(0, 0, 1)}`);
    const bundle = await env.TILES.get(`${prefix}/${entryBundlePath(0, 1)}`);
    expect(tile).not.toBeNull();
    expect(bundle).not.toBeNull();
    expect(new Uint8Array(await tile!.arrayBuffer())).toEqual(expectedTile);
    expect(new Uint8Array(await bundle!.arrayBuffer())).toEqual(expectedBundle);

    const servedTile = await SELF.fetch(
      `https://proof.driped.in/app/clex-chain/${tilePath(0, 0, 1)}`
    );
    const servedBundle = await SELF.fetch(
      `https://proof.driped.in/app/clex-chain/${entryBundlePath(0, 1)}`
    );
    expect(servedTile.status).toBe(200);
    expect(servedBundle.status).toBe(200);
    expect(new Uint8Array(await servedTile.arrayBuffer())).toEqual(expectedTile);
    expect(new Uint8Array(await servedBundle.arrayBuffer())).toEqual(expectedBundle);
  });

  it("returns deterministic pending identifiers through appendAsync", async () => {
    const logOrigin = origin("async-test");
    const entry = makeEntry(8);
    const [pendingId] = await proofCore.appendAsync(logOrigin, [entry]);
    const [receipt] = await proofCore.append(logOrigin, [entry]);
    expect(pendingId).toMatch(/^[0-9a-f]{64}$/u);
    expect(receipt?.index).toBe(0);
  });

  it("replays a post-R2-write fault byte-for-byte without duplicate indexes", async () => {
    const logOrigin = origin("fault-replay");
    const prefix = "ballot/fault-replay";
    const entries = [makeEntry(20), makeEntry(21)];
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    await sequencer.testArmPostR2Fault();
    await proofCore.appendAsync(logOrigin, entries);

    expect(await sequencer.testRunAlarm()).toBe("Injected test fault after R2 tile writes");
    const beforeRetry = await snapshotR2(`${prefix}/`);
    expect(beforeRetry.size).toBeGreaterThan(0);
    expect(beforeRetry.has(`${prefix}/checkpoint`)).toBe(false);

    await sequencer.testReleaseAlarmRetry();
    await vi.waitFor(
      async () => {
        const checkpoint = await env.TILES.get(`${prefix}/checkpoint`);
        expect(checkpoint).not.toBeNull();
        expect(parseCheckpoint(await checkpoint!.text()).size).toBe(BigInt(entries.length));
      },
      { interval: 25, timeout: 10_000 }
    );

    const afterRetry = await snapshotR2(`${prefix}/`);
    for (const [key, bytes] of beforeRetry) expect(afterRetry.get(key)).toEqual(bytes);
    expect(afterRetry.has(`${prefix}/checkpoint`)).toBe(true);

    const checkpointObject = await env.TILES.get(`${prefix}/checkpoint`);
    expect(checkpointObject).not.toBeNull();
    const checkpoint = await checkpointObject!.text();
    const verifierKey = await proofCore.verifierKey(logOrigin);
    const verifiedCheckpoint = verifyCheckpoint(checkpoint, [verifierKey]).checkpoint;
    expect(verifiedCheckpoint.size).toBe(BigInt(entries.length));

    const receipts = await proofCore.append(logOrigin, entries);
    const indexes = receipts.map((receipt) => receipt.index);
    expect(indexes).toEqual([0, 1]);
    expect(new Set(indexes).size).toBe(entries.length);
    for (const receipt of receipts) {
      expect(verifyReceipt(receipt, [verifierKey]).ok).toBe(true);
    }
  });

  it("reconciles registry state after checkpoint publication but before registry update", async () => {
    const logOrigin = origin("registry-retry");
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    await sequencer.testArmRegistryUpdateFault();
    await proofCore.appendAsync(logOrigin, [makeEntry(30)]);
    expect(await sequencer.testRunAlarm()).toBe("Injected test fault before registry update");
    expect(await registry.getOrigin(logOrigin)).toBeUndefined();

    await sequencer.testReleaseAlarmRetry();
    await vi.waitFor(
      async () => {
        const record = await registry.getOrigin(logOrigin);
        expect(record?.size).toBe(1n);
      },
      { interval: 25, timeout: 10_000 }
    );
    expect((await proofCore.receipt(logOrigin, 0)).index).toBe(0);
  });

  it("integrates 1000 concurrent appends with contiguous indices and consistency", async () => {
    const logOrigin = origin("concurrent-test");
    const [earlier] = await proofCore.append(logOrigin, [makeEntry(-1)]);
    const batches = await Promise.all(
      Array.from({ length: 50 }, (_, batch) =>
        proofCore.append(
          logOrigin,
          Array.from({ length: 20 }, (_, offset) => makeEntry(batch * 20 + offset))
        )
      )
    );
    const receipts = batches.flat();
    expect(receipts).toHaveLength(1_000);
    const indices = receipts.map((receipt) => receipt.index).sort((a, b) => a - b);
    expect(indices).toEqual(Array.from({ length: 1_000 }, (_, index) => index + 1));
    const key = await proofCore.verifierKey(logOrigin);
    for (const receipt of receipts) expect(verifyReceipt(receipt, [key]).ok).toBe(true);
    const oldCheckpoint = verifyCheckpoint(earlier!.checkpoint, [key]).checkpoint;
    const latest = await proofCore.consistency(logOrigin, oldCheckpoint.size);
    const current = parseCheckpoint(latest.checkpoint);
    expect(
      verifyConsistency(
        oldCheckpoint.size,
        current.size,
        oldCheckpoint.root,
        current.root,
        latest.proof.map(decodeBase64)
      )
    ).toBe(true);
  }, 120_000);

  it("waits for entries assigned to a subsequent integration batch", async () => {
    const logOrigin = origin("second-batch-test");
    const [firstBatch, secondBatch] = await Promise.all([
      proofCore.append(
        logOrigin,
        Array.from({ length: 4 }, (_, index) => makeEntry(index))
      ),
      proofCore.append(logOrigin, [makeEntry(4)])
    ]);
    expect(firstBatch).toHaveLength(4);
    expect(secondBatch).toHaveLength(1);
    expect(secondBatch[0]?.index).toBe(4);
  }, 120_000);

  it("waits for a large append that spans multiple sequencer batches", async () => {
    const logOrigin = origin("multi-batch-test");
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    const entries = Array.from({ length: 4_097 }, (_, index) => makeEntry(index + 10_000));
    const indexes = await sequencer.enqueue(logOrigin, entries);
    expect(indexes).toHaveLength(entries.length);
    expect(indexes[0]).toBe(0n);
    expect(indexes.at(-1)).toBe(BigInt(entries.length - 1));
    expect(new Set(indexes.map(String)).size).toBe(entries.length);
  }, 120_000);

  it("serves the exact partial tile and entry bundle written by the planner", async () => {
    const logOrigin = origin("tile-test");
    const entry = makeEntry(7);
    await proofCore.append(logOrigin, [entry]);
    const tile = await env.TILES.get(
      `${logOrigin.slice("proof.driped.in/".length)}/${tilePath(0, 0, 1)}`
    );
    const bundle = await env.TILES.get(
      `${logOrigin.slice("proof.driped.in/".length)}/${entryBundlePath(0, 1)}`
    );
    expect(tile).not.toBeNull();
    expect(bundle).not.toBeNull();
    const expectedTile = buildTileBytes([leafHash(entry)]);
    const expectedBundle = encodeEntryBundle([entry]);
    expect(new Uint8Array(await tile!.arrayBuffer())).toEqual(expectedTile);
    expect(new Uint8Array(await bundle!.arrayBuffer())).toEqual(expectedBundle);
    const servedTile = await SELF.fetch(
      `https://proof.driped.in/${logOrigin.slice("proof.driped.in/".length)}/${tilePath(0, 0, 1)}`
    );
    const servedBundle = await SELF.fetch(
      `https://proof.driped.in/${logOrigin.slice("proof.driped.in/".length)}/${entryBundlePath(0, 1)}`
    );
    expect(new Uint8Array(await servedTile.arrayBuffer())).toEqual(expectedTile);
    expect(new Uint8Array(await servedBundle.arrayBuffer())).toEqual(expectedBundle);
  });

  it("serves private audit reads only with a valid unexpired signature", async () => {
    const logOrigin = "proof.driped.in/audit/private-test";
    await proofCore.append(logOrigin, [makeEntry(4)]);
    const signed = await proofCore.signReadUrl(logOrigin, 60);
    const signedUrl = new URL(signed);
    const valid = await SELF.fetch(
      `https://proof.driped.in${signedUrl.pathname}${signedUrl.search}`
    );
    const tile = await SELF.fetch(
      `https://proof.driped.in/audit/private-test/${tilePath(0, 0, 1)}${signedUrl.search}`
    );
    const bundle = await SELF.fetch(
      `https://proof.driped.in/audit/private-test/${entryBundlePath(0, 1)}${signedUrl.search}`
    );
    expect(valid.status).toBe(200);
    expect(tile.status).toBe(200);
    expect(bundle.status).toBe(200);
    expect(valid.headers.get("cache-control")).toBe("private, no-store");
    expect(tile.headers.get("cache-control")).toBe("private, no-store");
    expect(bundle.headers.get("cache-control")).toBe("private, no-store");
    const url = new URL(signed);
    const unsigned = await SELF.fetch(`https://proof.driped.in${url.pathname}`);
    const expired = new URL(signed);
    expired.searchParams.set("exp", "1");
    const tampered = new URL(signed);
    tampered.searchParams.set("sig", `${tampered.searchParams.get("sig")}x`);
    expect(unsigned.status).toBe(404);
    expect(
      (await SELF.fetch(`https://proof.driped.in${expired.pathname}${expired.search}`)).status
    ).toBe(404);
    expect(
      (await SELF.fetch(`https://proof.driped.in${tampered.pathname}${tampered.search}`)).status
    ).toBe(404);
  });

  it("blocks appends and tile reads when the R2 budget is frozen", async () => {
    const logOrigin = "proof.driped.in/ballot/quota-test";
    await proofCore.append(logOrigin, [makeEntry(0)]);
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    await registry.setR2Budget({
      writesFrozen: true,
      readsFrozen: true,
      reasons: ["storage_limit", "class_b_limit"],
      storageBytes: 9_500_000_000,
      classA: 0,
      classB: 9_000_000,
      checkedAt: Date.now()
    });

    const appendError = await proofCore
      .append(logOrigin, [makeEntry(1)])
      .catch((error: unknown) => error);
    expect(appendError).toHaveProperty("message", "storage_quota_reached");
    const asyncAppendError = await proofCore
      .appendAsync(logOrigin, [makeEntry(1)])
      .catch((error: unknown) => error);
    expect(asyncAppendError).toHaveProperty("message", "storage_quota_reached");
    const tile = await SELF.fetch(`https://proof.driped.in/ballot/quota-test/${tilePath(0, 0, 1)}`);
    expect(tile.status).toBe(503);
    expect(tile.headers.get("retry-after")).toBe("3600");
    expect(await tile.json()).toEqual({ error: "read_quota_reached" });
    const endpoint = await SELF.fetch("https://proof.driped.in/v1/budget");
    const body = (await endpoint.json()) as Record<string, unknown>;
    expect(body.writesFrozen).toBe(true);
    expect(body.readsFrozen).toBe(true);
    expect(body).not.toHaveProperty("CF_ANALYTICS_TOKEN");
    expect(body).not.toHaveProperty("CF_ACCOUNT_ID");
  });

  it("blocks receipt, consistency, and sync append RPCs when reads are frozen", async () => {
    const logOrigin = "proof.driped.in/ballot/read-quota-test";
    await proofCore.append(logOrigin, [makeEntry(0)]);
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    const before = await registry.getOrigin(logOrigin);
    await registry.setR2Budget({
      writesFrozen: false,
      readsFrozen: true,
      reasons: ["class_b_limit"],
      storageBytes: 0,
      classA: 0,
      classB: 9_000_000,
      checkedAt: Date.now()
    });

    const receiptError = await proofCore.receipt(logOrigin, 0).catch((error: unknown) => error);
    expect(receiptError).toHaveProperty("message", "read_quota_reached");
    const consistencyError = await proofCore
      .consistency(logOrigin, 0n)
      .catch((error: unknown) => error);
    expect(consistencyError).toHaveProperty("message", "read_quota_reached");
    const appendError = await proofCore
      .append(logOrigin, [makeEntry(1)])
      .catch((error: unknown) => error);
    expect(appendError).toHaveProperty("message", "read_quota_reached");
    expect((await registry.getOrigin(logOrigin))?.size).toBe(before?.size);
  });
});
