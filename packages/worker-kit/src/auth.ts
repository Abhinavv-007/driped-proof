const DEFAULT_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

interface FirebaseJwk {
  kid?: unknown;
  kty?: unknown;
  alg?: unknown;
  use?: unknown;
  n?: unknown;
  e?: unknown;
  [key: string]: unknown;
}

interface FirebaseJwks {
  keys: FirebaseJwk[];
  expiresAt: number;
}

interface FirebaseClaims {
  aud?: unknown;
  iss?: unknown;
  sub?: unknown;
  exp?: unknown;
  iat?: unknown;
  auth_time?: unknown;
}

export interface FirebaseEnvironment {
  FIREBASE_PROJECT_ID: string;
  ENVIRONMENT?: string;
  TEST_JWKS_URL?: string;
}

const jwksCache = new Map<string, FirebaseJwks>();
const encoder = new TextEncoder();

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.length);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function base64UrlDecode(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error("invalid base64url");
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function parseJsonSegment(value: string): unknown {
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(base64UrlDecode(value))
  ) as unknown;
}

function safeTimestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

async function loadJwks(url: string, fetchImpl: typeof fetch, now: number): Promise<FirebaseJwk[]> {
  const cached = jwksCache.get(url);
  if (cached !== undefined && cached.expiresAt > now) return cached.keys;
  const response = await fetchImpl(url, { headers: { accept: "application/json" } });
  if (!response.ok) throw new Error("JWKS request failed");
  const body: unknown = await response.json();
  if (
    body === null ||
    typeof body !== "object" ||
    !Array.isArray((body as { keys?: unknown }).keys)
  ) {
    throw new Error("JWKS response invalid");
  }
  const keys = (body as { keys: unknown[] }).keys.filter(
    (key): key is FirebaseJwk => key !== null && typeof key === "object"
  );
  const maxAge = /(?:^|,)\s*max-age=(\d+)/iu.exec(response.headers.get("cache-control") ?? "");
  const lifetime = maxAge === null ? 3600 : Math.min(86_400, Number(maxAge[1]));
  jwksCache.set(url, { keys, expiresAt: now + Math.max(0, lifetime) * 1000 });
  return keys;
}

export async function verifyFirebaseToken(
  token: string,
  env: FirebaseEnvironment,
  options: { now?: number; fetchImpl?: typeof fetch } = {}
): Promise<string | null> {
  try {
    const pieces = token.split(".");
    if (pieces.length !== 3) return null;
    const header = parseJsonSegment(pieces[0] ?? "");
    const payload = parseJsonSegment(pieces[1] ?? "");
    if (
      header === null ||
      typeof header !== "object" ||
      payload === null ||
      typeof payload !== "object"
    ) {
      return null;
    }
    const jwtHeader = header as { alg?: unknown; kid?: unknown };
    const claims = payload as FirebaseClaims;
    if (
      jwtHeader.alg !== "RS256" ||
      typeof jwtHeader.kid !== "string" ||
      jwtHeader.kid.length === 0
    ) {
      return null;
    }
    const projectId = env.FIREBASE_PROJECT_ID;
    if (
      typeof claims.sub !== "string" ||
      claims.sub.length < 1 ||
      claims.sub.length > 128 ||
      claims.aud !== projectId ||
      claims.iss !== `https://securetoken.google.com/${projectId}` ||
      !safeTimestamp(claims.exp) ||
      !safeTimestamp(claims.iat) ||
      !safeTimestamp(claims.auth_time)
    ) {
      return null;
    }
    const now = options.now ?? Date.now();
    const nowSeconds = Math.floor(now / 1000);
    if (
      claims.exp < nowSeconds - 300 ||
      claims.iat > nowSeconds + 300 ||
      claims.auth_time > nowSeconds + 300 ||
      claims.auth_time > claims.iat + 300 ||
      claims.exp < claims.iat
    ) {
      return null;
    }
    const jwksUrl =
      env.ENVIRONMENT === "test" && typeof env.TEST_JWKS_URL === "string"
        ? env.TEST_JWKS_URL
        : DEFAULT_JWKS_URL;
    const keys = await loadJwks(jwksUrl, options.fetchImpl ?? fetch, now);
    const jwk = keys.find(
      (key) =>
        key.kid === jwtHeader.kid &&
        key.kty === "RSA" &&
        (key.alg === undefined || key.alg === "RS256") &&
        (key.use === undefined || key.use === "sig")
    );
    if (jwk === undefined) return null;
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk as JsonWebKey,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const signingInput = encoder.encode(`${pieces[0]}.${pieces[1]}`);
    return (await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      arrayBuffer(base64UrlDecode(pieces[2] ?? "")),
      arrayBuffer(signingInput)
    ))
      ? claims.sub
      : null;
  } catch {
    return null;
  }
}

export function clearJwksCacheForTest(): void {
  jwksCache.clear();
}
