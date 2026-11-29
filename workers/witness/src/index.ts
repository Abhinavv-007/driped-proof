import { DurableObject } from "cloudflare:workers";
import { Hono } from "hono";
import { securityTxtResponse } from "@driped/worker-kit";
import type { WitnessRecord, WitnessStateStore } from "./protocol.js";
import { handleAddCheckpoint, witnessVerifierKey } from "./protocol.js";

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
}

const app = new Hono<{ Bindings: Env }>();
app.get("/.well-known/security.txt", (context) => securityTxtResponse(context.req.raw));
app.get("/", (context) =>
  context.text(witnessVerifierKey(context.env.WITNESS_SEED, context.env.WITNESS_NAME))
);
app.post("/add-checkpoint", async (context) => {
  const id = context.env.STORE.idFromName("witness-state");
  return handleAddCheckpoint(context.req.raw, context.env, context.env.STORE.get(id));
});
app.get("/healthz", (context) => context.json({ ok: true }));
app.all("/add-checkpoint", (context) => context.text("Method not allowed", 405));
app.all("*", (context) => context.text("Not found", 404));

export default { fetch: app.fetch };
