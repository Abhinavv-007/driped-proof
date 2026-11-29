import { describe, expect, it, vi } from "vitest";
import {
  encodeBase64,
  encodeEntry,
  formatCheckpoint,
  leafHash,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { BufferFullError, DripedAudit } from "../src/index.js";

const alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
function base32(bytes: Uint8Array, length: number): string {
  let value = 0;
  let bits = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && output.length < length) {
      bits -= 5;
      output += alphabet[(value >>> bits) & 31];
    }
  }
  return output.slice(0, length);
}
const prefix = "drp_live_";
const body = "0123456789abcdefghjkmnpqrs";
const apiKey = `${prefix}${body}_${base32(sha256(new TextEncoder().encode(prefix + body)), 6)}`;
const seed = new Uint8Array(32).fill(5);

describe("DripedAudit client", () => {
  it("rejects a bad key and raises BufferFullError synchronously", async () => {
    expect(
      () => new DripedAudit({ apiKey: "bad", log: "test-log-1234", mode: "hosted" })
    ).toThrow();
    const client = new DripedAudit({
      apiKey,
      log: "test-log-1234",
      mode: "hosted",
      maxBuffer: 1,
      fetchImpl: async () => new Response("{}", { status: 202 })
    });
    client.log({ actor: "svc", action: "read", resource: "r", ts: 1 });
    expect(() => client.log({ actor: "svc", action: "read", resource: "r", ts: 2 })).toThrow(
      BufferFullError
    );
    await client.close();
  });

  it("sends commit-only metadata and calls onCommit with the salt", async () => {
    const onCommit = vi.fn();
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { events: Array<Record<string, unknown>> };
        expect(body.events[0]).toHaveProperty("c");
        expect(body.events[0]).not.toHaveProperty("actor");
      }
      return new Response("{}", { status: 202 });
    });
    const client = new DripedAudit({
      apiKey,
      log: "test-log-1234",
      mode: "commit",
      onCommit,
      fetchImpl
    });
    client.log({ actor: "svc", action: "read", resource: "r", ts: 10 });
    expect(onCommit).toHaveBeenCalledOnce();
    expect(onCommit.mock.calls[0]?.[0].salt).toHaveLength(32);
    await client.close();
  });

  it("waits for and locally verifies the final receipt", async () => {
    const origin = "proof.driped.in/audit/test-log-1234";
    const key = verifierKeyForSeed(origin, seed);
    const entry = encodeEntry({
      v: 1,
      kind: "audit.event",
      t: 1,
      c: "a".repeat(64)
    });
    const receipt = {
      v: 1 as const,
      origin,
      index: 0,
      entry: encodeBase64(entry),
      checkpoint: signNote(
        formatCheckpoint({ origin, size: 1n, root: leafHash(entry), extensions: [] }),
        origin,
        seed
      ),
      proof: []
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "POST") return new Response("{}", { status: 202 });
      if (url.endsWith("/key")) {
        return Response.json({ origin, key });
      }
      return Response.json(receipt);
    });
    const client = new DripedAudit({
      apiKey,
      log: "test-log-1234",
      mode: "hosted",
      fetchImpl
    });
    const handle = client.log({ actor: "svc", action: "read", resource: "/r", ts: 1000 });
    await expect(handle.final()).resolves.toEqual(receipt);
    await client.close();
  });

  it("retries rate limits and server errors before succeeding", async () => {
    const statuses = [429, 503, 202];
    const delays: number[] = [];
    const fetchImpl = vi.fn(async () => {
      const status = statuses.shift() ?? 202;
      return new Response("{}", {
        status,
        headers: status === 429 ? { "retry-after": "0" } : undefined
      });
    });
    const client = new DripedAudit({
      apiKey,
      log: "test-log-1234",
      mode: "hosted",
      fetchImpl,
      random: () => 0.5,
      sleep: async (milliseconds) => {
        delays.push(milliseconds);
      }
    });
    client.log({ actor: "svc", action: "read", resource: "/r", ts: 1000 });
    await client.flush();
    expect(fetchImpl).toHaveBeenCalledTimes(3);
    expect(delays).toEqual([0, 250]);
    await client.close();
  });

  it("never sends more than 100 events in one request", async () => {
    const batches: number[] = [];
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") {
        batches.push((JSON.parse(String(init.body)) as { events: unknown[] }).events.length);
      }
      return new Response("{}", { status: 202 });
    });
    const client = new DripedAudit({
      apiKey,
      log: "test-log-1234",
      mode: "hosted",
      fetchImpl
    });
    for (let index = 0; index < 201; index += 1) {
      client.log({ actor: "svc", action: "read", resource: "r", ts: index });
    }
    await client.flush();
    await client.close();
    expect(batches).toEqual([100, 100, 1]);
  });
});
