import { DurableObject } from "cloudflare:workers";
import { Hono } from "hono";
import { securityTxtResponse } from "@driped/worker-kit";
import type { WitnessRecord, WitnessStateStore } from "./protocol.js";
import { handleAddCheckpoint, readBoundedBody, witnessVerifierKey } from "./protocol.js";
import { withWitnessLock } from "./mutex.js";

export interface Env {
  STORE: DurableObjectNamespace<WitnessStore>;
  LOGS: string;
  WITNESS_SEED: string;
  WITNESS_NAME: string;
}

interface RecordRow {
  [key: string]: string | number | ArrayBuffer | null;
  size: string;
  root: ArrayBuffer;
}

export class WitnessStore extends DurableObject<Env> implements WitnessStateStore {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS origins (
        origin TEXT PRIMARY KEY,
        size TEXT NOT NULL,
        root BLOB NOT NULL
      )
    `);
  }

  async get(origin: string): Promise<WitnessRecord | undefined> {
    const row = this.ctx.storage.sql
      .exec<RecordRow>("SELECT size, root FROM origins WHERE origin = ?", origin)
      .toArray()[0];
    return row === undefined
      ? undefined
      : { size: BigInt(row.size), root: new Uint8Array(row.root).slice() };
  }

  async put(origin: string, record: WitnessRecord): Promise<void> {
    this.ctx.storage.sql.exec(
      `INSERT INTO origins (origin, size, root) VALUES (?, ?, ?)
       ON CONFLICT(origin) DO UPDATE SET size = excluded.size, root = excluded.root`,
      origin,
      record.size.toString(),
      record.root
    );
  }

  async addCheckpoint(
    body: string,
    contentType: string | null
  ): Promise<{ status: number; contentType: string; body: string }> {
    if (new TextEncoder().encode(body).length > 65_536) {
      return {
        status: 413,
        contentType: "text/plain; charset=utf-8",
        body: "request body exceeds 64 KiB"
      };
    }
    const request = new Request("https://witness.internal/add-checkpoint", {
      method: "POST",
      headers: contentType === null ? {} : { "content-type": contentType },
      body
    });
    const operation = async (): Promise<{ status: number; contentType: string; body: string }> => {
      const response = await handleAddCheckpoint(request, this.env, this);
      return {
        status: response.status,
        contentType: response.headers.get("content-type") ?? "text/plain; charset=utf-8",
        body: await response.text()
      };
    };
    return withWitnessLock(operation);
  }
}

const app = new Hono<{ Bindings: Env }>();
app.get("/.well-known/security.txt", (context) => securityTxtResponse(context.req.raw));
app.get("/", (context) =>
  context.text(witnessVerifierKey(context.env.WITNESS_SEED, context.env.WITNESS_NAME))
);
app.post("/add-checkpoint", async (context) => {
  const id = context.env.STORE.idFromName("witness-state");
  const body = await readBoundedBody(context.req.raw.body);
  if (body === null) return context.text("request body exceeds 64 KiB", 413);
  const result = await context.env.STORE.get(id).addCheckpoint(
    body,
    context.req.raw.headers.get("content-type")
  );
  return new Response(result.body, {
    status: result.status,
    headers: { "content-type": result.contentType }
  });
});
app.get("/healthz", (context) => context.json({ ok: true }));
app.all("/add-checkpoint", (context) => context.text("Method not allowed", 405));
app.all("*", (context) => context.text("Not found", 404));

export default { fetch: app.fetch };
