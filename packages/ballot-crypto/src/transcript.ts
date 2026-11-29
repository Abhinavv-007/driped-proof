import { sha512 } from "@noble/hashes/sha2.js";
import { encodeElement, encodeScalar, reduceWide } from "./group.js";
import type { Element } from "./group.js";

export const TAGS = {
  keygenPok: "glass-ballot/v1/keygen-pok",
  shareEnc: "glass-ballot/v1/share-enc",
  ballotRange: "glass-ballot/v1/ballot-range",
  ballotSum: "glass-ballot/v1/ballot-sum",
  decrypt: "glass-ballot/v1/decrypt",
  tracker: "glass-ballot/v1/tracker"
} as const;

export type TranscriptItem =
  | { type: "element"; value: Element }
  | { type: "scalar"; value: bigint }
  | { type: "bytes"; value: Uint8Array }
  | { type: "string"; value: string }
  | { type: "uint"; value: number | bigint };

const encoder = new TextEncoder();

function u32be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError("Transcript length is outside uint32 range");
  }
  return Uint8Array.of(value >>> 24, value >>> 16, value >>> 8, value);
}

function u64be(value: number | bigint): Uint8Array {
  let current = typeof value === "number" ? BigInt(value) : value;
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new RangeError("Transcript integer must be safe");
  }
  if (current < 0n || current > 0xffffffffffffffffn) {
    throw new RangeError("Transcript integer is outside uint64 range");
  }
  const result = new Uint8Array(8);
  for (let index = 7; index >= 0; index -= 1) {
    result[index] = Number(current & 0xffn);
    current >>= 8n;
  }
  return result;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function encodeItem(item: TranscriptItem): Uint8Array {
  switch (item.type) {
    case "element":
      return concat([Uint8Array.of(1), encodeElement(item.value)]);
    case "scalar":
      return concat([Uint8Array.of(2), encodeScalar(item.value)]);
    case "bytes":
      return concat([Uint8Array.of(3), u32be(item.value.length), item.value]);
    case "string": {
      const bytes = encoder.encode(item.value);
      return concat([Uint8Array.of(4), u32be(bytes.length), bytes]);
    }
    case "uint":
      return concat([Uint8Array.of(5), u64be(item.value)]);
  }
}

export function H(tag: string, items: readonly TranscriptItem[]): Uint8Array {
  const tagBytes = encoder.encode(tag);
  return sha512(concat([u32be(tagBytes.length), tagBytes, ...items.map(encodeItem)]));
}

export function Hs(tag: string, items: readonly TranscriptItem[]): bigint {
  return reduceWide(H(tag, items));
}
