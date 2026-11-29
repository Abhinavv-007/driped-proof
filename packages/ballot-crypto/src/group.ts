import { ristretto255 } from "@noble/curves/ed25519.js";
import { decodeHex, encodeHex } from "@driped/proof";

export interface Element {
  add(point: Element): Element;
  subtract(point: Element): Element;
  multiply(scalar: bigint): Element;
  equals(point: Element): boolean;
  is0(): boolean;
  toBytes(): Uint8Array;
}

export const SCALAR_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;
export const IDENTITY = ristretto255.Point.ZERO as unknown as Element;
export const GENERATOR = ristretto255.Point.BASE as unknown as Element;

function mod(value: bigint): bigint {
  const result = value % SCALAR_ORDER;
  return result < 0n ? result + SCALAR_ORDER : result;
}

export function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    value = (value << 8n) | BigInt(bytes[index] ?? 0);
  }
  return value;
}

export function bigIntToBytesLE(value: bigint, length = 32): Uint8Array {
  let current = value;
  const result = new Uint8Array(length);
  for (let index = 0; index < length; index += 1) {
    result[index] = Number(current & 0xffn);
    current >>= 8n;
  }
  if (current !== 0n) throw new RangeError("Integer does not fit in byte encoding");
  return result;
}

export function decodeScalar(encoded: Uint8Array): bigint {
  if (!(encoded instanceof Uint8Array) || encoded.length !== 32) {
    throw new TypeError("Scalar encoding must be 32 bytes");
  }
  const scalar = bytesToBigIntLE(encoded);
  if (scalar >= SCALAR_ORDER) throw new TypeError("Non-canonical scalar");
  return scalar;
}

export function decodeScalarHex(encoded: unknown): bigint {
  if (typeof encoded !== "string" || !/^[0-9a-f]{64}$(?![\s\S])/.test(encoded)) {
    throw new TypeError("Scalar must be 64 lowercase hex characters");
  }
  return decodeScalar(decodeHex(encoded));
}

export function encodeScalar(scalar: bigint): Uint8Array {
  return bigIntToBytesLE(mod(scalar));
}

export function encodeScalarHex(scalar: bigint): string {
  return encodeHex(encodeScalar(scalar));
}

export function reduceWide(encoded: Uint8Array): bigint {
  if (!(encoded instanceof Uint8Array) || encoded.length !== 64) {
    throw new TypeError("Wide scalar input must be 64 bytes");
  }
  return bytesToBigIntLE(encoded) % SCALAR_ORDER;
}

export function decodeElement(encoded: Uint8Array, nonIdentity = false): Element {
  if (!(encoded instanceof Uint8Array) || encoded.length !== 32) {
    throw new TypeError("Ristretto element encoding must be 32 bytes");
  }
  let point: Element;
  try {
    point = ristretto255.Point.fromBytes(encoded) as unknown as Element;
  } catch {
    throw new TypeError("Invalid canonical Ristretto element");
  }
  if (!equalBytes(point.toBytes(), encoded)) throw new TypeError("Non-canonical Ristretto element");
  if (nonIdentity && point.is0()) throw new TypeError("Ristretto identity is not allowed here");
  return point;
}

export function decodeElementHex(encoded: unknown, nonIdentity = false): Element {
  if (typeof encoded !== "string" || !/^[0-9a-f]{64}$(?![\s\S])/.test(encoded)) {
    throw new TypeError("Element must be 64 lowercase hex characters");
  }
  return decodeElement(decodeHex(encoded), nonIdentity);
}

export function encodeElement(point: Element): Uint8Array {
  return point.toBytes();
}

export function encodeElementHex(point: Element): string {
  return encodeHex(encodeElement(point));
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

export function scalarAdd(left: bigint, right: bigint): bigint {
  return mod(left + right);
}

export function scalarSub(left: bigint, right: bigint): bigint {
  return mod(left - right);
}

export function scalarMul(left: bigint, right: bigint): bigint {
  return mod(left * right);
}

export function scalarNegate(value: bigint): bigint {
  return mod(-value);
}

export function scalarPow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let factor = mod(base);
  let power = exponent;
  while (power > 0n) {
    if (power & 1n) result = scalarMul(result, factor);
    factor = scalarMul(factor, factor);
    power >>= 1n;
  }
  return result;
}

export function scalarInverse(value: bigint): bigint {
  if (mod(value) === 0n) throw new RangeError("Zero scalar has no inverse");
  return scalarPow(value, SCALAR_ORDER - 2n);
}

export function scalarDivide(numerator: bigint, denominator: bigint): bigint {
  return scalarMul(numerator, scalarInverse(denominator));
}

export function add(left: Element, right: Element): Element {
  return left.add(right);
}

export function subtract(left: Element, right: Element): Element {
  return left.subtract(right);
}

export function negate(point: Element): Element {
  return IDENTITY.subtract(point);
}

export function multiply(point: Element, scalar: bigint): Element {
  const reduced = mod(scalar);
  return reduced === 0n ? IDENTITY : point.multiply(reduced);
}

export function multiplyBase(scalar: bigint): Element {
  const reduced = mod(scalar);
  return reduced === 0n ? IDENTITY : GENERATOR.multiply(reduced);
}

export function equal(left: Element, right: Element): boolean {
  return left.equals(right);
}

export function sumPoints(points: readonly Element[]): Element {
  return points.reduce((sum, point) => sum.add(point), IDENTITY);
}

export type RandomBytes = (length: number) => Uint8Array;

export function secureRandomBytes(length: number): Uint8Array {
  const cryptoProvider = globalThis.crypto;
  if (cryptoProvider === undefined || typeof cryptoProvider.getRandomValues !== "function") {
    throw new Error("A cryptographically secure random source is unavailable");
  }
  return cryptoProvider.getRandomValues(new Uint8Array(length));
}

export function randomScalar(rng: RandomBytes = secureRandomBytes): bigint {
  return reduceWide(rng(64));
}

export function randomNonzeroScalar(rng: RandomBytes = secureRandomBytes): bigint {
  let value = randomScalar(rng);
  while (value === 0n) value = randomScalar(rng);
  return value;
}
