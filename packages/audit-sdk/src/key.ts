import { encodeHex } from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";

const alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
const encoder = new TextEncoder();

function base32(bytes: Uint8Array, length: number): string {
  let accumulator = 0;
  let bits = 0;
  let result = "";
  for (const byte of bytes) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5 && result.length < length) {
      bits -= 5;
      result += alphabet[(accumulator >>> bits) & 31];
    }
  }
  return result.slice(0, length);
}

export function parseApiKey(value: string): { mode: "live" | "test"; hash: string } | null {
  const match =
    /^drp_(live|test)_([0-9abcdefghjkmnpqrstvwxyz]{26})_([0-9abcdefghjkmnpqrstvwxyz]{6})$/u.exec(
      value
    );
  if (match === null) return null;
  const prefix = `drp_${match[1]}_`;
  if (base32(sha256(encoder.encode(`${prefix}${match[2]}`)), 6) !== match[3]) return null;
  return { mode: match[1] as "live" | "test", hash: encodeHex(sha256(encoder.encode(value))) };
}
