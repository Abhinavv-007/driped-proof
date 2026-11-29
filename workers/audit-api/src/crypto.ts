import { decodeBase64, encodeHex } from "@driped/proof";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { createWrappedDek, getWrappedDek } from "./data.js";
import type { Env } from "./types.js";

const encoder = new TextEncoder();
const crockford = "0123456789abcdefghjkmnpqrstvwxyz";

function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

function bufferSource(value: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(value.length);
  copy.set(value);
  return copy.buffer;
}

function base32(bytes: Uint8Array, length: number): string {
  let accumulator = 0;
  let bits = 0;
  let output = "";
  for (const byte of bytes) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5 && output.length < length) {
      bits -= 5;
      output += crockford[(accumulator >>> bits) & 31];
    }
  }
  if (bits > 0 && output.length < length) output += crockford[(accumulator << (5 - bits)) & 31];
  return output.slice(0, length);
}

function prefixFor(mode: "live" | "test"): string {
  return `drp_${mode}_`;
}

function checksum(prefix: string, body: string): string {
  return base32(sha256(encoder.encode(`${prefix}${body}`)), 6);
}

export interface CreatedApiKey {
  key: string;
  keyHash: string;
  mode: "live" | "test";
}

export function createApiKey(mode: "live" | "test"): CreatedApiKey {
  const prefix = prefixFor(mode);
  const body = base32(randomBytes(17), 26);
  const key = `${prefix}${body}_${checksum(prefix, body)}`;
  return { key, keyHash: encodeHex(sha256(encoder.encode(key))), mode };
}

export function createWebhookSecret(env: Env): Uint8Array {
  return hmac(sha256, encoder.encode(env.WEBHOOK_SIGNING_SALT), randomBytes(32));
}

export function parseApiKey(key: string): { mode: "live" | "test"; hash: string } | null {
  const match =
    /^drp_(live|test)_([0-9abcdefghjkmnpqrstvwxyz]{26})_([0-9abcdefghjkmnpqrstvwxyz]{6})$/u.exec(
      key
    );
  if (match === null) return null;
  const mode = match[1] as "live" | "test";
  const prefix = prefixFor(mode);
  if (checksum(prefix, match[2] ?? "") !== match[3]) return null;
  return { mode, hash: encodeHex(sha256(encoder.encode(key))) };
}

export function sha256Hex(value: Uint8Array | string): string {
  return encodeHex(sha256(typeof value === "string" ? encoder.encode(value) : value));
}

function masterKey(env: Env): Uint8Array {
  const key = decodeBase64(env.AUDIT_MASTER_KEY);
  if (key.length !== 32) throw new Error("AUDIT_MASTER_KEY must be 32 bytes of base64");
  return key;
}

export async function deriveKek(env: Env, tenantId: string, context = ""): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", bufferSource(masterKey(env)), "HKDF", false, [
    "deriveBits"
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: bufferSource(new Uint8Array(32)),
      info: bufferSource(encoder.encode(`driped-audit-kek/${tenantId}/${context}`))
    },
    key,
    256
  );
  return new Uint8Array(bits);
}

export async function subjectHash(env: Env, tenantId: string, subject: string): Promise<string> {
  return encodeHex(
    hmac(sha256, await deriveKek(env, tenantId, "subject-hash"), encoder.encode(subject))
  );
}

async function wrapDek(kek: Uint8Array, dekBytes: Uint8Array): Promise<Uint8Array> {
  const kekKey = await crypto.subtle.importKey("raw", bufferSource(kek), "AES-KW", false, [
    "wrapKey"
  ]);
  const dekKey = await crypto.subtle.importKey(
    "raw",
    bufferSource(dekBytes),
    { name: "AES-GCM" },
    true,
    ["encrypt", "decrypt"]
  );
  return new Uint8Array(await crypto.subtle.wrapKey("raw", dekKey, kekKey, "AES-KW"));
}

async function unwrapDek(kek: Uint8Array, wrapped: Uint8Array): Promise<Uint8Array> {
  const kekKey = await crypto.subtle.importKey("raw", bufferSource(kek), "AES-KW", false, [
    "unwrapKey"
  ]);
  const key = await crypto.subtle.unwrapKey(
    "raw",
    bufferSource(wrapped),
    kekKey,
    "AES-KW",
    { name: "AES-GCM" },
    true,
    ["encrypt", "decrypt"]
  );
  return new Uint8Array(await crypto.subtle.exportKey("raw", key));
}

export async function eventDek(
  env: Env,
  tenantId: string,
  logId: string,
  subjectKey: string,
  generation: number,
  now: number
): Promise<Uint8Array> {
  const existing = await getWrappedDek(tenantId, logId, subjectKey, generation, env.DB);
  const keyContext = eventKekContext(logId, subjectKey, generation);
  const kek = await deriveKek(env, tenantId, keyContext);
  if (existing !== null) return unwrapDek(kek, existing);
  const dek = randomBytes(32);
  const created = await wrapDek(kek, dek);
  if (await createWrappedDek(tenantId, logId, subjectKey, generation, created, now, env.DB))
    return dek;
  const stored = await getWrappedDek(tenantId, logId, subjectKey, generation, env.DB);
  if (stored === null) throw new Error("Failed to persist a wrapped event key");
  return unwrapDek(kek, stored);
}

export async function existingEventDek(
  env: Env,
  tenantId: string,
  logId: string,
  subjectKey: string,
  generation: number,
  wrapped: Uint8Array
): Promise<Uint8Array> {
  const kek = await deriveKek(env, tenantId, eventKekContext(logId, subjectKey, generation));
  return unwrapDek(kek, wrapped);
}

function eventKekContext(logId: string, subjectKey: string, generation: number): string {
  const context = `log/${logId}/subject/${subjectKey}`;
  return generation === 0 ? context : `${context}/generation/${generation}`;
}

function associatedData(logId: string, eventId: string): Uint8Array {
  const left = encoder.encode(logId);
  const right = encoder.encode(eventId);
  const data = new Uint8Array(left.length + right.length);
  data.set(left);
  data.set(right, left.length);
  return data;
}

export async function encryptPayload(
  dek: Uint8Array,
  logId: string,
  eventId: string,
  plaintext: Uint8Array
): Promise<Uint8Array> {
  const iv = randomBytes(12);
  const key = await crypto.subtle.importKey("raw", bufferSource(dek), { name: "AES-GCM" }, false, [
    "encrypt"
  ]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: bufferSource(iv),
        additionalData: bufferSource(associatedData(logId, eventId))
      },
      key,
      bufferSource(plaintext)
    )
  );
  const output = new Uint8Array(iv.length + ciphertext.length);
  output.set(iv);
  output.set(ciphertext, iv.length);
  return output;
}

export async function decryptPayload(
  dek: Uint8Array,
  logId: string,
  eventId: string,
  ciphertext: Uint8Array
): Promise<Uint8Array> {
  if (ciphertext.length < 28) throw new Error("Encrypted event payload is truncated");
  const key = await crypto.subtle.importKey("raw", bufferSource(dek), { name: "AES-GCM" }, false, [
    "decrypt"
  ]);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: bufferSource(ciphertext.slice(0, 12)),
        additionalData: bufferSource(associatedData(logId, eventId))
      },
      key,
      bufferSource(ciphertext.slice(12))
    )
  );
}

export async function encryptAlertSecret(
  env: Env,
  tenantId: string,
  alertId: string,
  secret: Uint8Array
): Promise<Uint8Array> {
  const iv = randomBytes(12);
  const key = await crypto.subtle.importKey(
    "raw",
    bufferSource(await deriveKek(env, tenantId, `alert/${alertId}`)),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: bufferSource(iv),
        additionalData: bufferSource(encoder.encode(`alert:${alertId}`))
      },
      key,
      bufferSource(secret)
    )
  );
  const output = new Uint8Array(iv.length + encrypted.length);
  output.set(iv);
  output.set(encrypted, iv.length);
  return output;
}

export async function decryptAlertSecret(
  env: Env,
  tenantId: string,
  alertId: string,
  encrypted: Uint8Array
): Promise<Uint8Array> {
  if (encrypted.length < 28) throw new Error("Encrypted alert secret is truncated");
  const key = await crypto.subtle.importKey(
    "raw",
    bufferSource(await deriveKek(env, tenantId, `alert/${alertId}`)),
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: bufferSource(encrypted.slice(0, 12)),
        additionalData: bufferSource(encoder.encode(`alert:${alertId}`))
      },
      key,
      bufferSource(encrypted.slice(12))
    )
  );
}

export function webhookUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    const hostname = url.hostname.toLowerCase().replace(/\.$/u, "");
    const ipv4 = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/u.test(hostname);
    if (
      url.protocol !== "https:" ||
      url.username !== "" ||
      url.password !== "" ||
      (url.port !== "" && url.port !== "443") ||
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".internal") ||
      hostname.startsWith("[") ||
      ipv4
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

export function randomId(): string {
  return crypto.randomUUID();
}

export function auditLogId(tenantSlug: string): string {
  return `${tenantSlug}-${base32(randomBytes(5), 8)}`;
}

export function auditSlug(value: string): string {
  const normalized = value
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "-")
    .replace(/^-+|-+$/gu, "")
    .slice(0, 32)
    .replace(/-+$/u, "");
  return normalized.length >= 3 ? normalized : `tenant-${normalized || "org"}`;
}

export function randomBase64(bytes: number): string {
  const raw = randomBytes(bytes);
  let binary = "";
  for (const byte of raw) binary += String.fromCharCode(byte);
  return btoa(binary);
}
