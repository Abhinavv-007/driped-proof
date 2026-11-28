import { entryBundlePath, tilePath } from "@driped/proof";

function parseIndex(groups: string[]): bigint | null {
  if (groups.length === 0) return null;
  const final = groups[groups.length - 1];
  if (final === undefined || !/^[0-9]{3}$/u.test(final)) return null;
  let index = 0n;
  for (const group of groups.slice(0, -1)) {
    const match = /^x([0-9]{3})$/u.exec(group);
    if (match === null) return null;
    index = index * 1000n + BigInt(match[1] ?? "0");
  }
  return index * 1000n + BigInt(final);
}

function partialSuffix(parts: string[]): { groups: string[]; width?: number } | null {
  const partialAt = parts.findIndex((part) => part.includes(".p"));
  if (partialAt === -1) return { groups: parts };
  if (
    partialAt !== parts.length - 2 ||
    parts[partialAt] === undefined ||
    !parts[partialAt]!.endsWith(".p") ||
    parts[partialAt + 1] === undefined ||
    !/^[1-9][0-9]{0,2}$/u.test(parts[partialAt + 1]!)
  ) {
    return null;
  }
  const width = Number(parts[partialAt + 1]);
  if (width > 255) return null;
  const finalGroup = parts[partialAt]!.slice(0, -2);
  return { groups: [...parts.slice(0, partialAt), finalGroup], width };
}

export function isValidTileResourcePath(path: string): boolean {
  const parts = path.split("/");
  if (parts[0] !== "tile") return false;
  const entries = parts[1] === "entries";
  const prefixLength = entries ? 2 : 2;
  const level = entries ? undefined : Number(parts[1]);
  if (
    !entries &&
    (!Number.isInteger(level) || level! < 0 || level! > 63 || String(level) !== parts[1])
  ) {
    return false;
  }
  const suffix = partialSuffix(parts.slice(prefixLength));
  if (suffix === null) return false;
  const index = parseIndex(suffix.groups);
  if (index === null) return false;
  try {
    const canonical = entries
      ? entryBundlePath(index, suffix.width)
      : tilePath(level!, index, suffix.width);
    return canonical === path;
  } catch {
    return false;
  }
}
