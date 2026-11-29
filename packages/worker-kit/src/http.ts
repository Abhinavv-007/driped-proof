export class HttpFailure extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly retryAfter?: number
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

export function integer(value: unknown, minimum = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum;
}

export async function readJson(request: Request, maximumBytes = 32_768): Promise<unknown> {
  const contentType = request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType !== "application/json") throw new HttpFailure(415, "unsupported_media_type");
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null && /^(0|[1-9][0-9]*)$/u.test(contentLength)) {
    if (Number(contentLength) > maximumBytes) throw new HttpFailure(413, "body_too_large");
  }
  if (request.body === null) throw new HttpFailure(400, "invalid_json");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > maximumBytes) {
      await reader.cancel();
      throw new HttpFailure(413, "body_too_large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch {
    throw new HttpFailure(400, "invalid_json");
  }
}

export function bearerToken(request: Request): string | null {
  const authorization = request.headers.get("authorization");
  if (authorization === null || !authorization.startsWith("Bearer ")) return null;
  const token = authorization.slice(7);
  return token.length <= 8192 && token.split(".").length === 3 ? token : null;
}

export function safeEqual(left: string, right: string): boolean {
  const encoder = new TextEncoder();
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }
  return difference === 0;
}

export function objectString(value: Record<string, unknown>, key: string, maximum: number): string {
  const result = value[key];
  if (typeof result !== "string" || result.length === 0 || result.length > maximum) {
    throw new HttpFailure(400, "invalid_request");
  }
  return result;
}
