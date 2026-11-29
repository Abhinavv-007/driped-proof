import {
  decodeHex,
  encodeBase64,
  formatCheckpoint,
  leafHash,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { describe, expect, it } from "vitest";
import {
  checkpointOriginFromBody,
  handleAddCheckpoint,
  type WitnessEnv,
  type WitnessRecord,
  type WitnessStateStore
} from "../src/protocol.js";
import { withWitnessLock } from "../src/mutex.js";

const origin = "proof.driped.in/rights";
const logSeed = new Uint8Array(32).fill(7);
const witnessSeed = new Uint8Array(32).fill(9);
const verifierKey = verifierKeyForSeed(origin, logSeed);
const env: WitnessEnv = {
  LOGS: JSON.stringify([{ origin, vkey: verifierKey }]),
  WITNESS_SEED: "09".repeat(32),
  WITNESS_NAME: "witness-1.driped.in"
};

class MemoryStore implements WitnessStateStore {
  record?: WitnessRecord;

  async get(): Promise<WitnessRecord | undefined> {
    return this.record;
  }

  async put(_origin: string, record: WitnessRecord): Promise<void> {
    this.record = record;
  }
}

function signedCheckpoint(
  logOrigin = origin,
  seed = logSeed,
  size = 0n,
  root = rootFromLeaves([])
): string {
  const body = formatCheckpoint({ origin: logOrigin, size, root, extensions: [] });
  return signNote(body, logOrigin, seed);
}

function request(
  checkpoint: string,
  oldSize = 0n,
  proof: Uint8Array[] = [],
  contentType?: string
): Request {
  const proofLines = proof.map(encodeBase64).join("\n");
  const body =
    proof.length === 0
      ? `old ${oldSize}\n\n${checkpoint}`
      : `old ${oldSize}\n${proofLines}\n\n${checkpoint}`;
  return new Request("https://witness.example/add-checkpoint", {
    method: "POST",
    headers: contentType === undefined ? {} : { "content-type": contentType },
    body
  });
}

describe("tlog witness protocol", () => {
  it("accepts a valid signed checkpoint and returns a named cosignature", async () => {
    const response = await handleAddCheckpoint(
      request(signedCheckpoint()),
      env,
      new MemoryStore(),
      1000
    );
    expect(response.status).toBe(200);
    expect(await response.text()).toMatch(/^— witness-1\.driped\.in /u);
  });

  it("returns 409 and the stored size when old size is stale", async () => {
    const store = new MemoryStore();
    store.record = { size: 5n, root: rootFromLeaves([]) };
    const response = await handleAddCheckpoint(request(signedCheckpoint()), env, store);
    expect(response.status).toBe(409);
    expect(response.headers.get("content-type")).toContain("text/x.tlog.size");
    expect(await response.text()).toBe("5");
  });

  it("rejects invalid consistency proofs with 422", async () => {
    const badProof = new Uint8Array(32);
    const response = await handleAddCheckpoint(
      request(signedCheckpoint(), 0n, [badProof]),
      env,
      new MemoryStore()
    );
    expect(response.status).toBe(422);
  });

  it("rejects an invalid root for an empty checkpoint with 422", async () => {
    const invalidCheckpoint = signedCheckpoint(origin, logSeed, 0n, new Uint8Array(32).fill(1));
    const response = await handleAddCheckpoint(request(invalidCheckpoint), env, new MemoryStore());
    expect(response.status).toBe(422);
  });

  it("rejects an invalid log signature with 403", async () => {
    const bad = signedCheckpoint(origin, witnessSeed);
    const response = await handleAddCheckpoint(request(bad), env, new MemoryStore());
    expect(response.status).toBe(403);
  });

  it("returns 404 for an unknown log origin", async () => {
    const badOrigin = "proof.driped.in/rights-other";
    const response = await handleAddCheckpoint(
      request(signedCheckpoint(badOrigin)),
      env,
      new MemoryStore()
    );
    expect(response.status).toBe(404);
  });

  it("rejects oversized bodies and unsupported media types before parsing", async () => {
    const oversized = new Request("https://witness.example/add-checkpoint", {
      method: "POST",
      body: "x".repeat(65_537)
    });
    const tooLarge = await handleAddCheckpoint(oversized, env, new MemoryStore());
    const unsupported = await handleAddCheckpoint(
      request(signedCheckpoint(), 0n, [], "application/json"),
      env,
      new MemoryStore()
    );
    expect(tooLarge.status).toBe(413);
    expect(unsupported.status).toBe(415);
  });

  it("rejects more than 64 proof hashes", async () => {
    const proof = Array.from({ length: 65 }, () => new Uint8Array(32));
    const response = await handleAddCheckpoint(
      request(signedCheckpoint(), 0n, proof),
      env,
      new MemoryStore()
    );
    expect(response.status).toBe(422);
  });

  it("returns 405 for a wrong method and 404 for an unknown route", async () => {
    const wrongMethod = await handleAddCheckpoint(
      new Request("https://witness.example/add-checkpoint"),
      env,
      new MemoryStore()
    );
    const wrongPath = await handleAddCheckpoint(
      new Request("https://witness.example/unknown", { method: "POST", body: "x" }),
      env,
      new MemoryStore()
    );
    expect(wrongMethod.status).toBe(405);
    expect(wrongPath.status).toBe(404);
  });

  it("serializes concurrent requests for the same origin", async () => {
    const store = new MemoryStore();
    const entry = new TextEncoder().encode("entry");
    const checkpoint = signedCheckpoint(origin, logSeed, 1n, rootFromLeaves([entry]));
    const createRequest = (): Request => request(checkpoint);
    const handle = (): Promise<Response> =>
      withWitnessLock(() => handleAddCheckpoint(createRequest(), env, store, 1000));
    const responses = await Promise.all([handle(), handle()]);
    expect(responses.map((response) => response.status)).toEqual([200, 409]);
    expect(store.record?.size).toBe(1n);
    expect(leafHash(entry)).toHaveLength(32);
  });

  it("serializes malformed-origin requests with every other checkpoint update", async () => {
    const malformedBody = "old 0\n\nnot a signed checkpoint";
    expect(checkpointOriginFromBody(malformedBody)).toBeNull();

    const order: string[] = [];
    let release!: () => void;
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const malformed = withWitnessLock(async () => {
      order.push("malformed-start");
      await blocked;
      order.push("malformed-end");
    });
    const valid = withWitnessLock(async () => {
      order.push("valid");
    });

    await Promise.resolve();
    expect(order).toEqual(["malformed-start"]);
    release();
    await Promise.all([malformed, valid]);
    expect(order).toEqual(["malformed-start", "malformed-end", "valid"]);
  });

  it("exposes the verifier key using the configured witness name", async () => {
    const { witnessVerifierKey } = await import("../src/protocol.js");
    expect(witnessVerifierKey(env.WITNESS_SEED, env.WITNESS_NAME)).toContain(
      "witness-1.driped.in+"
    );
    expect(decodeHex(env.WITNESS_SEED)).toHaveLength(32);
  });
});
