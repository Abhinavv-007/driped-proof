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
import { describe, expect, it } from "vitest";
import type { Env } from "../src/types.js";

interface ProofCoreClient {
  append(origin: string, entries: Uint8Array[]): Promise<Receipt[]>;
  appendAsync(origin: string, entries: Uint8Array[]): Promise<string[]>;
  receipt(origin: string, index: number): Promise<Receipt>;
  consistency(origin: string, oldSize: bigint): Promise<{ checkpoint: string; proof: string[] }>;
  signReadUrl(origin: string, ttlSeconds: number): Promise<string>;
  verifierKey(origin: string): Promise<string>;
}

const proofCore = (workerExports as unknown as { ProofCore: ProofCoreClient }).ProofCore;
const env = workerEnv as unknown as Env;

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

  it("returns deterministic pending identifiers through appendAsync", async () => {
    const logOrigin = origin("async-test");
    const entry = makeEntry(8);
    const [pendingId] = await proofCore.appendAsync(logOrigin, [entry]);
    const [receipt] = await proofCore.append(logOrigin, [entry]);
    expect(pendingId).toMatch(/^[0-9a-f]{64}$/u);
    expect(receipt?.index).toBe(0);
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
});
