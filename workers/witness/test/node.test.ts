import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import {
  encodeEntry,
  formatCheckpoint,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { createWitnessNodeServer } from "../src/node.js";
import type { WitnessEnv, WitnessRecord, WitnessStateStore } from "../src/protocol.js";

const origin = "proof.driped.in/rights";
const logSeed = new Uint8Array(32).fill(7);

class MemoryStore implements WitnessStateStore {
  record?: WitnessRecord;

  async get(): Promise<WitnessRecord | undefined> {
    return this.record;
  }

  async put(_origin: string, record: WitnessRecord): Promise<void> {
    this.record = record;
  }
}

function checkpoint(): string {
  const entry = encodeEntry({ v: 1, kind: "node.test", t: 1, c: "a".repeat(64) });
  return signNote(
    formatCheckpoint({ origin, size: 1n, root: rootFromLeaves([entry]), extensions: [] }),
    origin,
    logSeed
  );
}

async function startServer(config: WitnessEnv, state: WitnessStateStore) {
  const server = createWitnessNodeServer(config, state);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address() as AddressInfo;
  return { server, base: `http://127.0.0.1:${address.port}` };
}

describe("witness Node HTTP runner", () => {
  it("serializes concurrent add-checkpoint requests for the same origin", async () => {
    const config: WitnessEnv = {
      LOGS: JSON.stringify([{ origin, vkey: verifierKeyForSeed(origin, logSeed) }]),
      WITNESS_SEED: "09".repeat(32),
      WITNESS_NAME: "witness-node.driped.in"
    };
    const state = new MemoryStore();
    const { server, base } = await startServer(config, state);
    try {
      const body = `old 0\n\n${checkpoint()}`;
      const responses = await Promise.all(
        Array.from({ length: 8 }, () =>
          fetch(`${base}/add-checkpoint`, {
            method: "POST",
            headers: { "content-type": "text/plain" },
            body
          })
        )
      );
      expect(responses.map((response) => response.status).sort()).toEqual([
        200, 409, 409, 409, 409, 409, 409, 409
      ]);
      expect(state.record?.size).toBe(1n);
      expect(await (await fetch(`${base}/`)).text()).toContain("witness-node.driped.in+");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("returns suitable method, path, and body-size statuses", async () => {
    const config: WitnessEnv = {
      LOGS: JSON.stringify([{ origin, vkey: verifierKeyForSeed(origin, logSeed) }]),
      WITNESS_SEED: "09".repeat(32),
      WITNESS_NAME: "witness-node.driped.in"
    };
    const { server, base } = await startServer(config, new MemoryStore());
    try {
      const wrongMethod = await fetch(`${base}/add-checkpoint`);
      const wrongPath = await fetch(`${base}/unknown`, { method: "POST", body: "x" });
      const oversized = await fetch(`${base}/add-checkpoint`, {
        method: "POST",
        body: "x".repeat(65_537)
      });
      expect(wrongMethod.status).toBe(405);
      expect(wrongPath.status).toBe(404);
      expect(oversized.status).toBe(413);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
