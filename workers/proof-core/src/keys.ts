import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { decodeHex, verifierKeyForSeed } from "@driped/proof";
import type { Env } from "./types.js";
import { originPath } from "./origins.js";

const ROOT_ORIGIN = "proof.driped.in/root";

export function signingSeed(
  origin: string,
  env: Pick<Env, "LOG_MASTER_SEED" | "ROOT_SEED">
): Uint8Array {
  const secret = origin === ROOT_ORIGIN ? env.ROOT_SEED : env.LOG_MASTER_SEED;
  const master = decodeHex(secret);
  if (master.length !== 32) throw new Error("Configured log master seed must be 32 bytes");
  const encoder = new TextEncoder();
  const info = encoder.encode(`driped-proof/log-key/v1/${origin}`);
  return hkdf(sha256, master, encoder.encode("driped-proof"), info, 32);
}

export function verifierKeyForOrigin(
  origin: string,
  env: Pick<Env, "LOG_MASTER_SEED" | "ROOT_SEED">
): string {
  originPath(origin);
  return verifierKeyForSeed(origin, signingSeed(origin, env));
}
