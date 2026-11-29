import { RightsError } from "./errors.js";

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const TOKEN_PATTERN = /^DPDP-([0-9A-Z]{4})-([0-9A-Z]{4})$/iu;

export type RequestTokenRandom = (length: number) => Uint8Array;

function randomBytes(length: number): Uint8Array {
  const cryptoProvider = globalThis.crypto;
  if (cryptoProvider === undefined || typeof cryptoProvider.getRandomValues !== "function") {
    throw new RightsError("A secure random source is unavailable", "RANDOM_UNAVAILABLE");
  }
  return cryptoProvider.getRandomValues(new Uint8Array(length));
}

function luhnCheck(body: string): string {
  let sum = 0;
  let factor = 2;
  for (let index = body.length - 1; index >= 0; index -= 1) {
    const digit = ALPHABET.indexOf(body[index] ?? "");
    if (digit < 0) throw new RightsError("Invalid request token", "TOKEN_INVALID");
    const product = digit * factor;
    sum += Math.floor(product / 32) + (product % 32);
    factor = factor === 2 ? 1 : 2;
  }
  return ALPHABET[(32 - (sum % 32)) % 32] ?? "";
}

export function newRequestToken(rng: RequestTokenRandom = randomBytes): string {
  const bytes = rng(7);
  if (!(bytes instanceof Uint8Array) || bytes.length !== 7) {
    throw new RightsError("Token random source must return seven bytes", "RANDOM_INVALID");
  }
  const body = Array.from(bytes, (byte) => ALPHABET[byte & 31] ?? "0").join("");
  const value = `${body}${luhnCheck(body)}`;
  return `DPDP-${value.slice(0, 4)}-${value.slice(4)}`;
}

export function parseRequestToken(value: string): string {
  const match = TOKEN_PATTERN.exec(value);
  if (match === null) throw new RightsError("Invalid request token", "TOKEN_INVALID");
  const body = `${match[1] ?? ""}${match[2] ?? ""}`.toUpperCase();
  if ([...body].some((character) => !ALPHABET.includes(character))) {
    throw new RightsError("Invalid request token", "TOKEN_INVALID");
  }
  if (body[7] !== luhnCheck(body.slice(0, 7))) {
    throw new RightsError("Invalid request token check character", "TOKEN_CHECK_INVALID");
  }
  return `DPDP-${body.slice(0, 4)}-${body.slice(4)}`;
}
