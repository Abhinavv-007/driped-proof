import { decodeBase64, encodeBase64 } from "@driped/proof";
import type { Env } from "./types.js";

export interface PushPayload {
  title: string;
  body: string;
  requestId: string;
}

export interface PushSubscription {
  endpoint: string;
  p256dh: string;
  auth: string;
}

export interface WebPushKeyMaterial {
  contentEncryptionKey: Uint8Array;
  nonce: Uint8Array;
}

const encoder = new TextEncoder();
const utf8 = (text: string): Uint8Array => encoder.encode(text);

function asArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.length);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function base64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function fromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error("invalid base64url");
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  return decodeBase64(`${base64}${"=".repeat((4 - (base64.length % 4)) % 4)}`);
}

async function hkdf(
  input: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
  cryptoProvider: Crypto
): Promise<Uint8Array> {
  const key = await cryptoProvider.subtle.importKey("raw", asArrayBuffer(input), "HKDF", false, [
    "deriveBits"
  ]);
  const derived = await cryptoProvider.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: asArrayBuffer(salt),
      info: asArrayBuffer(info)
    },
    key,
    length * 8
  );
  return new Uint8Array(derived);
}

export async function deriveWebPushKeyMaterial(
  sharedSecret: Uint8Array,
  authSecret: Uint8Array,
  salt: Uint8Array,
  userAgentPublicKey: Uint8Array,
  asPublicKey: Uint8Array,
  cryptoProvider: Crypto = crypto
): Promise<WebPushKeyMaterial> {
  if (
    sharedSecret.length !== 32 ||
    authSecret.length !== 16 ||
    salt.length !== 16 ||
    userAgentPublicKey.length !== 65 ||
    asPublicKey.length !== 65
  ) {
    throw new Error("invalid Web Push key material");
  }
  const inputKeyMaterial = await hkdf(
    sharedSecret,
    authSecret,
    new Uint8Array([...utf8("WebPush: info"), 0, ...userAgentPublicKey, ...asPublicKey]),
    32,
    cryptoProvider
  );
  return {
    contentEncryptionKey: await hkdf(
      inputKeyMaterial,
      salt,
      utf8("Content-Encoding: aes128gcm\0"),
      16,
      cryptoProvider
    ),
    nonce: await hkdf(inputKeyMaterial, salt, utf8("Content-Encoding: nonce\0"), 12, cryptoProvider)
  };
}

export async function encryptWebPushPayload(
  payload: PushPayload,
  subscription: PushSubscription,
  cryptoProvider: Crypto = crypto
): Promise<Uint8Array> {
  const userAgentPublicKey = fromBase64Url(subscription.p256dh);
  const authSecret = fromBase64Url(subscription.auth);
  if (userAgentPublicKey.length !== 65 || authSecret.length !== 16) {
    throw new Error("invalid subscription keys");
  }
  const userAgentKey = await cryptoProvider.subtle.importKey(
    "raw",
    asArrayBuffer(userAgentPublicKey),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sender = (await cryptoProvider.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  )) as CryptoKeyPair;
  const senderPublicKey = new Uint8Array(
    await cryptoProvider.subtle.exportKey("raw", sender.publicKey)
  );
  const sharedSecret = new Uint8Array(
    await cryptoProvider.subtle.deriveBits(
      { name: "ECDH", public: userAgentKey },
      sender.privateKey,
      256
    )
  );
  const salt = cryptoProvider.getRandomValues(new Uint8Array(16));
  const material = await deriveWebPushKeyMaterial(
    sharedSecret,
    authSecret,
    salt,
    userAgentPublicKey,
    senderPublicKey,
    cryptoProvider
  );
  const plaintext = new Uint8Array([
    ...utf8(
      JSON.stringify({
        title: payload.title,
        body: payload.body,
        requestId: payload.requestId
      })
    ),
    2
  ]);
  const key = await cryptoProvider.subtle.importKey(
    "raw",
    asArrayBuffer(material.contentEncryptionKey),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ciphertext = new Uint8Array(
    await cryptoProvider.subtle.encrypt(
      { name: "AES-GCM", iv: asArrayBuffer(material.nonce), tagLength: 128 },
      key,
      asArrayBuffer(plaintext)
    )
  );
  const header = new Uint8Array(16 + 4 + 1 + senderPublicKey.length);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096, false);
  header[20] = senderPublicKey.length;
  header.set(senderPublicKey, 21);
  const output = new Uint8Array(header.length + ciphertext.length);
  output.set(header);
  output.set(ciphertext, header.length);
  return output;
}

export function allowedPushEndpoint(value: string): URL | null {
  try {
    const url = new URL(value);
    const hostname = url.hostname.toLowerCase();
    const allowed =
      hostname === "fcm.googleapis.com" ||
      hostname === "updates.push.services.mozilla.com" ||
      hostname === "web.push.apple.com" ||
      (hostname.endsWith(".notify.windows.com") &&
        hostname.split(".").length >= 4 &&
        !hostname.startsWith("."));
    if (
      url.protocol !== "https:" ||
      url.port !== "" ||
      url.username !== "" ||
      url.password !== "" ||
      url.hash !== "" ||
      !allowed
    ) {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

export async function vapidToken(
  endpoint: string,
  env: Pick<Env, "VAPID_PRIVATE_KEY" | "VAPID_SUBJECT">,
  nowSeconds = Math.floor(Date.now() / 1000),
  cryptoProvider: Crypto = crypto
): Promise<string> {
  const url = allowedPushEndpoint(endpoint);
  if (
    url === null ||
    !env.VAPID_PRIVATE_KEY ||
    !env.VAPID_SUBJECT ||
    !/^(?:mailto:[^\s@]+@[^\s@]+|https:\/\/[^\s]+)$/u.test(env.VAPID_SUBJECT)
  ) {
    throw new Error("VAPID is not configured");
  }
  const privateKeyBytes = fromBase64Url(env.VAPID_PRIVATE_KEY);
  const privateKey = await cryptoProvider.subtle.importKey(
    "pkcs8",
    asArrayBuffer(privateKeyBytes),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const header = base64Url(utf8(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = base64Url(
    utf8(
      JSON.stringify({
        aud: url.origin,
        exp: nowSeconds + 12 * 60 * 60,
        sub: env.VAPID_SUBJECT
      })
    )
  );
  const signingInput = `${header}.${claims}`;
  const signature = new Uint8Array(
    await cryptoProvider.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      asArrayBuffer(utf8(signingInput))
    )
  );
  return `${signingInput}.${base64Url(signature)}`;
}

export async function sendWebPush(
  endpoint: string,
  subscription: PushSubscription,
  payload: PushPayload,
  env: Pick<Env, "VAPID_PUBLIC_KEY" | "VAPID_PRIVATE_KEY" | "VAPID_SUBJECT">,
  fetchImpl: typeof fetch = fetch
): Promise<Response> {
  const url = allowedPushEndpoint(endpoint);
  if (url === null || !env.VAPID_PUBLIC_KEY) throw new Error("Push endpoint rejected");
  const body = await encryptWebPushPayload(payload, subscription);
  const jwt = await vapidToken(endpoint, env);
  const publicKey = env.VAPID_PUBLIC_KEY.replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
  return fetchImpl(url, {
    method: "POST",
    redirect: "manual",
    headers: {
      authorization: `vapid t=${jwt}, k=${publicKey}`,
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      ttl: "60"
    },
    body: asArrayBuffer(body)
  });
}
