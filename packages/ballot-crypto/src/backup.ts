import { decodeBase64, encodeBase64, jcsBytes } from "@driped/proof";
import { secureRandomBytes } from "./group.js";
import type { RandomBytes } from "./group.js";

export interface TrusteeBackup {
  e_i: string;
  a_i: string[];
  s_i: string;
  context: {
    electionId: string;
    manifestDigest: string;
    trusteeIndex: number;
  };
}

export interface EncryptedBackup {
  v: 1;
  salt: string;
  nonce: string;
  ciphertext: string;
}

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

async function derive(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    "raw",
    arrayBuffer(new TextEncoder().encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: arrayBuffer(salt), iterations: 600_000 },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptBackup(
  backup: TrusteeBackup,
  passphrase: string,
  rng: RandomBytes = secureRandomBytes
): Promise<EncryptedBackup> {
  const salt = rng(16);
  const nonce = rng(12);
  if (salt.length !== 16 || nonce.length !== 12) throw new TypeError("Invalid backup RNG output");
  const key = await derive(passphrase, salt);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: arrayBuffer(nonce) },
      key,
      arrayBuffer(jcsBytes(backup))
    )
  );
  return {
    v: 1,
    salt: encodeBase64(salt),
    nonce: encodeBase64(nonce),
    ciphertext: encodeBase64(ciphertext)
  };
}

export async function decryptBackup(
  encrypted: EncryptedBackup,
  passphrase: string
): Promise<TrusteeBackup> {
  if (encrypted.v !== 1) throw new TypeError("Unsupported trustee backup version");
  const salt = decodeBase64(encrypted.salt);
  const nonce = decodeBase64(encrypted.nonce);
  if (salt.length !== 16 || nonce.length !== 12) throw new TypeError("Invalid trustee backup");
  const key = await derive(passphrase, salt);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: arrayBuffer(nonce) },
    key,
    arrayBuffer(decodeBase64(encrypted.ciphertext))
  );
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)) as unknown;
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).sort().join(",") !== "a_i,context,e_i,s_i"
  ) {
    throw new TypeError("Invalid trustee backup plaintext");
  }
  const record = value as Record<string, unknown>;
  if (
    typeof record.e_i !== "string" ||
    !Array.isArray(record.a_i) ||
    !record.a_i.every((item) => typeof item === "string") ||
    typeof record.s_i !== "string"
  ) {
    throw new TypeError("Invalid trustee backup plaintext");
  }
  const context = record.context;
  if (
    context === null ||
    typeof context !== "object" ||
    Array.isArray(context) ||
    Object.keys(context).sort().join(",") !== "electionId,manifestDigest,trusteeIndex"
  ) {
    throw new TypeError("Invalid trustee backup plaintext");
  }
  const contextRecord = context as Record<string, unknown>;
  if (
    typeof contextRecord.electionId !== "string" ||
    typeof contextRecord.manifestDigest !== "string" ||
    typeof contextRecord.trusteeIndex !== "number" ||
    !Number.isSafeInteger(contextRecord.trusteeIndex)
  ) {
    throw new TypeError("Invalid trustee backup plaintext");
  }
  return {
    e_i: record.e_i,
    a_i: record.a_i as string[],
    s_i: record.s_i,
    context: {
      electionId: contextRecord.electionId,
      manifestDigest: contextRecord.manifestDigest,
      trusteeIndex: contextRecord.trusteeIndex
    }
  };
}
