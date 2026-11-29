export class HttpFailure extends Error {
  constructor(
    readonly status: number,
    readonly code: string
  ) {
    super(code);
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

export function integer(value: unknown, min = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min;
}

export async function readJson(request: Request): Promise<{ value: unknown; bytes: Uint8Array }> {
  const contentType = request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType !== "application/json") throw new HttpFailure(415, "unsupported_media_type");
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null && /^(0|[1-9][0-9]*)$/u.test(contentLength)) {
    if (Number(contentLength) > 65_536) throw new HttpFailure(413, "body_too_large");
  }
  if (request.body === null) throw new HttpFailure(400, "invalid_json");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 65_536) {
      await reader.cancel();
      throw new HttpFailure(413, "body_too_large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { value: JSON.parse(text) as unknown, bytes };
  } catch {
    throw new HttpFailure(400, "invalid_json");
  }
}

export function bearerToken(request: Request): string | null {
  const authorization = request.headers.get("authorization");
  if (authorization === null || !authorization.startsWith("Bearer ")) return null;
  const token = authorization.slice(7);
  return token.length === 43 ? token : null;
}

export function queryInteger(value: string | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!/^(0|[1-9][0-9]*)$/u.test(value)) throw new HttpFailure(400, "invalid_pagination");
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new HttpFailure(400, "invalid_pagination");
  return parsed;
}
