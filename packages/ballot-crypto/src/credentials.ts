import { ed25519 } from "@noble/curves/ed25519.js";
import { encodeHex } from "@driped/proof";
import { secureRandomBytes } from "./group.js";
import type { RandomBytes } from "./group.js";

export interface Credential {
  seed: Uint8Array;
  publicKey: Uint8Array;
}

export function createCredential(rng: RandomBytes = secureRandomBytes): Credential {
  const seed = rng(32);
  if (seed.length !== 32) throw new TypeError("Credential RNG must return 32 bytes");
  return { seed, publicKey: credentialPublicKey(seed) };
}

export function credentialPublicKey(seed: Uint8Array): Uint8Array {
  if (seed.length !== 32) throw new TypeError("Credential seed must be 32 bytes");
  return ed25519.getPublicKey(seed);
}

export function createCredentials(
  count: number,
  rng: RandomBytes = secureRandomBytes
): Credential[] {
  if (!Number.isSafeInteger(count) || count < 1) throw new RangeError("Invalid voter count");
  const credentials = Array.from({ length: count }, () => createCredential(rng));
  credentials.sort((left, right) => {
    const leftKey = encodeHex(left.publicKey);
    const rightKey = encodeHex(right.publicKey);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
  for (let index = 1; index < credentials.length; index += 1) {
    if (
      encodeHex(credentials[index - 1]?.publicKey ?? new Uint8Array()) ===
      encodeHex(credentials[index]?.publicKey ?? new Uint8Array())
    ) {
      throw new Error("Duplicate credential generated");
    }
  }
  return credentials;
}

export function credentialKeys(credentials: readonly Credential[]): string[] {
  return credentials.map((credential) => encodeHex(credential.publicKey));
}

export function validateCredentialKeys(keys: unknown, expectedCount: number): keys is string[] {
  if (!Array.isArray(keys) || keys.length !== expectedCount) return false;
  let previous = "";
  for (const key of keys) {
    if (typeof key !== "string" || !/^[0-9a-f]{64}$(?![\s\S])/.test(key) || key <= previous)
      return false;
    previous = key;
  }
  return true;
}
