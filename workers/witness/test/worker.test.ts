import { env as workerEnv } from "cloudflare:workers";
import { SELF } from "cloudflare:test";
import { encodeEntry, formatCheckpoint, rootFromLeaves, signNote } from "@driped/proof";
import { describe, expect, it } from "vitest";
import type { Env } from "../src/index.js";

const origin = "proof.driped.in/rights";
const logSeed = new Uint8Array(32).fill(7);
const env = workerEnv as unknown as Env;

describe("witness Worker Durable Object serialization", () => {
  it("accepts exactly one concurrent checkpoint update with a shared old size", async () => {
    const entry = encodeEntry({ v: 1, kind: "witness.test", t: 1, c: "a".repeat(64) });
    const checkpoint = signNote(
      formatCheckpoint({
        origin,
        size: 1n,
        root: rootFromLeaves([entry]),
        extensions: []
      }),
      origin,
      logSeed
    );
    const body = `old 0\n\n${checkpoint}`;
    const responses = await Promise.all(
      Array.from({ length: 2 }, () =>
        SELF.fetch("https://witness.example/add-checkpoint", {
          method: "POST",
          headers: { "content-type": "text/plain" },
          body
        })
      )
    );
    expect(responses.map((response) => response.status).sort()).toEqual([200, 409]);
    expect(env.WITNESS_NAME).toBe("witness-worker.driped.in");
  });
});
