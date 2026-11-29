import { describe, expect, it } from "vitest";
import { parseApiKey } from "../src/key.js";
import { sha256 } from "@noble/hashes/sha2.js";

const alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
function b32(bytes: Uint8Array, length: number): string {
  let acc = 0;
  let bits = 0;
  let out = "";
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < length) {
      bits -= 5;
      out += alphabet[(acc >>> bits) & 31];
    }
  }
  return out;
}

describe("Audit API keys", () => {
  it("validates the public checksum and mode prefix", () => {
    const prefix = "drp_live_";
    const body = "0123456789abcdefghjkmnpqrs";
    const checksum = b32(sha256(new TextEncoder().encode(prefix + body)), 6);
    const key = `${prefix}${body}_${checksum}`;
    expect(parseApiKey(key)?.mode).toBe("live");
    expect(parseApiKey(`${key.slice(0, -1)}0`)).toBeNull();
  });
});
