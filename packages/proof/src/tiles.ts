import { invariant, ProofError } from "./errors.js";
import { leafHash, nodeHash, type Hash } from "./merkle.js";

/** Height in the C2SP tlog-tiles v1.0.0 format. */
export const TILE_HEIGHT = 8;
/** Number of hashes in a complete C2SP tile. */
export const TILE_WIDTH = 256;

/** Tile reader suitable for browsers, Workers, and Node runtimes. */
export interface TileReader {
  /** Fetch resources in the same order as `paths`; each response must be one tile body. */
  readTiles(paths: readonly string[]): Promise<Uint8Array[]>;
}

/** Resource descriptor for a full or partial hash tile. */
export interface TileResource {
  level: number;
  index: bigint;
  width: number;
  path: string;
}

function asSize(size: number | bigint): bigint {
  if (typeof size === "number") {
    invariant(
      Number.isSafeInteger(size) && size >= 0,
      "Tree size must be a non-negative safe integer"
    );
    return BigInt(size);
  }
  invariant(size >= 0n && size <= 0x7fffffffffffffffn, "Tree size is outside the supported range");
  return size;
}

/** Encode a tile number as C2SP's padded, `x`-prefixed 3-digit path groups. */
export function encodeTileIndex(index: number | bigint): string {
  const value = typeof index === "number" ? BigInt(index) : index;
  invariant(value >= 0n, "Tile index must be non-negative");
  const groups: string[] = [];
  let text = value.toString();
  while (text.length > 3) {
    groups.unshift(text.slice(-3));
    text = text.slice(0, -3);
  }
  groups.unshift(text.padStart(3, "0"));
  return groups
    .map((group, position) => `${position === groups.length - 1 ? "" : "x"}${group}`)
    .join("/");
}

/** Return the immutable hash-tile path at a level and tile index. */
export function tilePath(level: number, index: number | bigint, partialWidth?: number): string {
  invariant(
    Number.isInteger(level) && level >= 0 && level <= 63,
    "Tile level must be between 0 and 63"
  );
  const suffix = partialWidth === undefined ? "" : `.p/${partialWidth}`;
  if (partialWidth !== undefined) {
    invariant(
      Number.isInteger(partialWidth) && partialWidth >= 1 && partialWidth <= 255,
      "Invalid partial tile width"
    );
  }
  return `tile/${level}/${encodeTileIndex(index)}${suffix}`;
}

/** Return the immutable entry-bundle path for a tile number and optional partial width. */
export function entryBundlePath(index: number | bigint, partialWidth?: number): string {
  const suffix = partialWidth === undefined ? "" : `.p/${partialWidth}`;
  if (partialWidth !== undefined) {
    invariant(
      Number.isInteger(partialWidth) && partialWidth >= 1 && partialWidth <= 255,
      "Invalid partial bundle width"
    );
  }
  return `tile/entries/${encodeTileIndex(index)}${suffix}`;
}

/** Enumerate every full and non-empty partial tile required by a checkpoint size. */
export function tileResourcesForSize(size: number | bigint): TileResource[] {
  const remaining = asSize(size);
  const resources: TileResource[] = [];
  let scale = 1n;
  for (let level = 0; level <= 63 && remaining >= scale; level += 1) {
    const nodes = remaining / scale;
    const fullCount = nodes / 256n;
    const remainder = Number(nodes % 256n);
    invariant(fullCount <= 1_000_000n, "Tile listing is too large to materialize");
    for (let index = 0n; index < fullCount; index += 1n) {
      resources.push({ level, index, width: 256, path: tilePath(level, index) });
    }
    if (remainder > 0) {
      resources.push({
        level,
        index: fullCount,
        width: remainder,
        path: tilePath(level, fullCount, remainder)
      });
    }
    scale *= 256n;
  }
  return resources;
}

/** Enumerate entry bundles for a tree size, including its rightmost partial bundle. */
export function entryBundlePathsForSize(size: number | bigint): string[] {
  const n = asSize(size);
  const full = n / 256n;
  const remainder = Number(n % 256n);
  invariant(full <= 1_000_000n, "Entry bundle listing is too large to materialize");
  const paths: string[] = [];
  for (let index = 0n; index < full; index += 1n) paths.push(entryBundlePath(index));
  if (remainder > 0) paths.push(entryBundlePath(full, remainder));
  return paths;
}

/** Concatenate one to 256 32-byte hashes into a tile body. */
export function buildTileBytes(hashes: readonly Hash[]): Uint8Array {
  invariant(
    hashes.length >= 1 && hashes.length <= TILE_WIDTH,
    "Tile width must be between 1 and 256"
  );
  const bytes = new Uint8Array(hashes.length * 32);
  hashes.forEach((hash, index) => {
    invariant(hash instanceof Uint8Array && hash.length === 32, "Tile hashes must be 32 bytes");
    bytes.set(hash, index * 32);
  });
  return bytes;
}

/** Decode tile bytes, requiring the expected width when supplied. */
export function parseTileBytes(bytes: Uint8Array, expectedWidth?: number): Hash[] {
  invariant(
    bytes instanceof Uint8Array && bytes.length > 0 && bytes.length % 32 === 0,
    "Invalid tile byte length"
  );
  const width = bytes.length / 32;
  invariant(width <= TILE_WIDTH, "Tile is wider than 256 hashes");
  if (expectedWidth !== undefined)
    invariant(width === expectedWidth, "Tile width does not match its path");
  return Array.from({ length: width }, (_, index) => bytes.slice(index * 32, (index + 1) * 32));
}

/** Encode entries into a C2SP sequence of uint16 big-endian length-prefixed records. */
export function encodeEntryBundle(entries: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const entry of entries) {
    invariant(entry.length < 65536, "Entry exceeds uint16 bundle limit");
    total += 2 + entry.length;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const entry of entries) {
    output[offset] = (entry.length >>> 8) & 0xff;
    output[offset + 1] = entry.length & 0xff;
    output.set(entry, offset + 2);
    offset += entry.length + 2;
  }
  return output;
}

/**
 * Strictly parse a C2SP entry bundle, rejecting truncated data, counts over 256,
 * and an optional expected-count mismatch.
 */
export function parseEntryBundle(bytes: Uint8Array, expectedCount?: number): Uint8Array[] {
  invariant(bytes instanceof Uint8Array, "Bundle must be bytes");
  if (expectedCount !== undefined) {
    invariant(
      Number.isInteger(expectedCount) && expectedCount >= 0 && expectedCount <= TILE_WIDTH,
      "Invalid expected entry count"
    );
  }
  const entries: Uint8Array[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (
      entries.length === TILE_WIDTH ||
      (expectedCount !== undefined && entries.length === expectedCount)
    ) {
      throw new ProofError("Entry bundle has trailing data", "INVALID_BUNDLE");
    }
    if (offset + 2 > bytes.length)
      throw new ProofError("Truncated entry length prefix", "INVALID_BUNDLE");
    const length = (bytes[offset] ?? 0) * 256 + (bytes[offset + 1] ?? 0);
    offset += 2;
    if (offset + length > bytes.length)
      throw new ProofError("Truncated entry payload", "INVALID_BUNDLE");
    entries.push(bytes.slice(offset, offset + length));
    offset += length;
  }
  if (expectedCount !== undefined && entries.length !== expectedCount) {
    throw new ProofError("Entry bundle has the wrong number of entries", "INVALID_BUNDLE");
  }
  return entries;
}

function largestPowerLessThan(value: bigint): bigint {
  let power = 1n;
  while (power * 2n < value) power *= 2n;
  return power;
}

class TileHashReader {
  private readonly cache = new Map<string, Promise<Hash[]>>();

  constructor(
    private readonly size: bigint,
    private readonly reader: TileReader
  ) {}

  private async node(level: number, index: bigint): Promise<Hash> {
    const scale = 256n ** BigInt(level);
    const count = this.size / scale;
    invariant(index >= 0n && index < count, "Requested tile hash is outside the tree");
    const tileIndex = index / 256n;
    const offset = Number(index % 256n);
    const fullTiles = count / 256n;
    const width = Number(count % 256n);
    const isPartial = tileIndex === fullTiles && width > 0;
    const path = tilePath(level, tileIndex, isPartial ? width : undefined);
    let response = this.cache.get(path);
    if (response === undefined) {
      response = (async () => {
        const bodies = await this.reader.readTiles([path]);
        invariant(bodies.length === 1, "Tile reader returned the wrong number of bodies");
        return parseTileBytes(bodies[0] ?? new Uint8Array(), isPartial ? width : 256);
      })();
      this.cache.set(path, response);
    }
    const tile = await response;
    const hash = tile[offset];
    invariant(hash !== undefined, "Tile does not contain the requested hash");
    return hash;
  }

  async range(start: bigint, count: bigint): Promise<Hash> {
    invariant(
      count > 0n && start >= 0n && start + count <= this.size,
      "Hash range is outside the tree"
    );
    if ((count & (count - 1n)) === 0n) {
      const height = count.toString(2).length - 1;
      if (height % TILE_HEIGHT === 0) {
        const level = height / TILE_HEIGHT;
        const scale = 256n ** BigInt(level);
        if (start % scale === 0n) return this.node(level, start / scale);
      }
      if (count === 1n) return this.node(0, start);
      const half = count / 2n;
      return nodeHash(await this.range(start, half), await this.range(start + half, half));
    }
    const split = largestPowerLessThan(count);
    return nodeHash(await this.range(start, split), await this.range(start + split, count - split));
  }
}

/** Compute the RFC 6962 root using only C2SP hash tiles. */
export async function rootFromTiles(size: number | bigint, reader: TileReader): Promise<Hash> {
  const n = asSize(size);
  if (n === 0n) {
    const { sha256 } = await import("@noble/hashes/sha2.js");
    return sha256(new Uint8Array());
  }
  return new TileHashReader(n, reader).range(0n, n);
}

async function inclusionFromRange(
  tiles: TileHashReader,
  start: bigint,
  size: bigint,
  index: bigint
): Promise<Hash[]> {
  if (size === 1n) return [];
  const split = largestPowerLessThan(size);
  if (index < split) {
    return [
      ...(await inclusionFromRange(tiles, start, split, index)),
      await tiles.range(start + split, size - split)
    ];
  }
  return [
    ...(await inclusionFromRange(tiles, start + split, size - split, index - split)),
    await tiles.range(start, split)
  ];
}

/** Compute an RFC 6962 inclusion path by fetching only the needed tiles. */
export async function inclusionProofFromTiles(
  index: number | bigint,
  size: number | bigint,
  reader: TileReader
): Promise<Hash[]> {
  const i = typeof index === "number" ? BigInt(index) : index;
  const n = asSize(size);
  invariant(i >= 0n && i < n, "Index is outside the tree");
  return inclusionFromRange(new TileHashReader(n, reader), 0n, n, i);
}

async function consistencyFromRange(
  tiles: TileHashReader,
  m: bigint,
  start: bigint,
  n: bigint,
  complete: boolean
): Promise<Hash[]> {
  if (m === n) return complete ? [] : [await tiles.range(start, n)];
  const split = largestPowerLessThan(n);
  if (m <= split) {
    return [
      ...(await consistencyFromRange(tiles, m, start, split, complete)),
      await tiles.range(start + split, n - split)
    ];
  }
  return [
    ...(await consistencyFromRange(tiles, m - split, start + split, n - split, false)),
    await tiles.range(start, split)
  ];
}

/** Compute an RFC 9162 consistency path using only C2SP hash tiles. */
export async function consistencyProofFromTiles(
  oldSize: number | bigint,
  newSize: number | bigint,
  reader: TileReader
): Promise<Hash[]> {
  const m = asSize(oldSize);
  const n = asSize(newSize);
  invariant(m <= n, "Old tree size cannot exceed new tree size");
  if (m === 0n || m === n) return [];
  return consistencyFromRange(new TileHashReader(n, reader), m, 0n, n, true);
}

/** Hash entry bytes to the corresponding RFC 6962 leaf hash. */
export function hashTileEntry(entry: Uint8Array): Hash {
  return leafHash(entry);
}
