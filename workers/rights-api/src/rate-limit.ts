import { DurableObject } from "cloudflare:workers";
import { isRecord } from "@driped/worker-kit";

export class RateLimiter extends DurableObject {
  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") return Response.json({ error: "not_found" }, { status: 404 });
    const mode = new URL(request.url).pathname;
    if (mode !== "/check" && mode !== "/peek") {
      return Response.json({ error: "not_found" }, { status: 404 });
    }
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "invalid_request" }, { status: 400 });
    }
    if (
      !isRecord(body) ||
      Object.keys(body).sort().join(",") !== "key,limit" ||
      typeof body.key !== "string" ||
      body.key.length === 0 ||
      typeof body.limit !== "number" ||
      !Number.isSafeInteger(body.limit) ||
      body.limit < 1
    ) {
      return Response.json({ error: "invalid_request" }, { status: 400 });
    }
    const key = body.key as string;
    const limit = body.limit as number;
    const consume = mode === "/check";
    const now = Date.now();
    const result = await this.ctx.storage.transaction(async (transaction) => {
      const timestamps =
        (await transaction.get<number[]>(key))?.filter((time) => time > now - 60_000) ?? [];
      if (timestamps.length >= limit) {
        return {
          allowed: false,
          retryAfter: Math.max(1, Math.ceil(((timestamps[0] ?? now) + 60_000 - now) / 1000))
        };
      }
      if (consume) {
        timestamps.push(now);
        await transaction.put(key, timestamps);
      }
      return { allowed: true, retryAfter: 0 };
    });
    return Response.json(result);
  }
}
