import { DurableObject } from "cloudflare:workers";
import { rootFromLeaves } from "@driped/proof";
import { originVisibility } from "./origins.js";
import type { Env, RegistryAlert, RegistryOrigin } from "./types.js";
import { usageUnknownBudget, type R2BudgetState } from "./r2-budget.js";

interface OriginRow {
  [key: string]: string | number | ArrayBuffer | null;
  origin: string;
  visibility: "public" | "private";
  size: string;
  root: ArrayBuffer;
  updated_at: number;
  last_root_logged_size: string;
  last_cosigned_root_size: string;
  last_seen_size: string;
  last_seen_root: ArrayBuffer;
}

interface AlertRow {
  [key: string]: string | number | ArrayBuffer | null;
  id: number;
  origin: string;
  message: string;
  created_at: number;
}

function asBytes(value: Uint8Array | ArrayBuffer): Uint8Array {
  return value instanceof Uint8Array ? value.slice() : new Uint8Array(value);
}

function fromRow(row: OriginRow): RegistryOrigin {
  return {
    ...row,
    size: BigInt(row.size),
    root: asBytes(row.root),
    last_root_logged_size: BigInt(row.last_root_logged_size),
    last_cosigned_root_size: BigInt(row.last_cosigned_root_size),
    last_seen_size: BigInt(row.last_seen_size),
    last_seen_root: asBytes(row.last_seen_root)
  };
}

export class Registry extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS origins (
        origin TEXT PRIMARY KEY,
        visibility TEXT NOT NULL,
        size TEXT NOT NULL,
        root BLOB NOT NULL,
        updated_at INTEGER NOT NULL,
        last_root_logged_size TEXT NOT NULL DEFAULT '0',
        last_cosigned_root_size TEXT NOT NULL DEFAULT '0',
        last_seen_size TEXT NOT NULL DEFAULT '0',
        last_seen_root BLOB NOT NULL
      )
    `);
    const columns = this.ctx.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(origins)")
      .toArray();
    if (!columns.some((column) => column.name === "last_cosigned_root_size")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE origins ADD COLUMN last_cosigned_root_size TEXT NOT NULL DEFAULT '0'"
      );
    }
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        origin TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `);
  }

  async updateOrigin(origin: string, size: bigint, root: Uint8Array): Promise<void> {
    const visibility = originVisibility(origin);
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO origins (
        origin, visibility, size, root, updated_at, last_seen_size, last_seen_root
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(origin) DO UPDATE SET
        visibility = excluded.visibility,
        size = excluded.size,
        root = excluded.root,
        updated_at = excluded.updated_at`,
      origin,
      visibility,
      size.toString(),
      root,
      now,
      size.toString(),
      root
    );
  }

  async getOrigin(origin: string): Promise<RegistryOrigin | undefined> {
    const row = this.ctx.storage.sql
      .exec<OriginRow>("SELECT * FROM origins WHERE origin = ?", origin)
      .toArray()[0];
    return row === undefined ? undefined : fromRow(row);
  }

  async listOrigins(): Promise<RegistryOrigin[]> {
    return this.ctx.storage.sql
      .exec<OriginRow>("SELECT * FROM origins ORDER BY origin")
      .toArray()
      .map(fromRow);
  }

  async setR2Budget(state: R2BudgetState): Promise<void> {
    await this.ctx.storage.put("r2Budget", state);
  }

  async getR2Budget(): Promise<R2BudgetState> {
    return (await this.ctx.storage.get<R2BudgetState>("r2Budget")) ?? usageUnknownBudget();
  }

  async markRootLogged(origin: string, size: bigint): Promise<void> {
    this.ctx.storage.sql.exec(
      "UPDATE origins SET last_root_logged_size = ? WHERE origin = ?",
      size.toString(),
      origin
    );
  }

  async markRootCosigned(size: bigint): Promise<void> {
    this.ctx.storage.sql.exec(
      "UPDATE origins SET last_cosigned_root_size = ? WHERE origin = ?",
      size.toString(),
      "proof.driped.in/root"
    );
  }

  async observe(
    origin: string,
    size: bigint,
    root: Uint8Array
  ): Promise<RegistryOrigin | undefined> {
    const current = await this.getOrigin(origin);
    if (current === undefined) return undefined;
    this.ctx.storage.sql.exec(
      "UPDATE origins SET last_seen_size = ?, last_seen_root = ? WHERE origin = ?",
      size.toString(),
      root,
      origin
    );
    return current;
  }

  async addAlert(origin: string, message: string): Promise<void> {
    this.ctx.storage.sql.exec(
      "INSERT INTO alerts (origin, message, created_at) VALUES (?, ?, ?)",
      origin,
      message.slice(0, 512),
      Date.now()
    );
  }

  async listAlerts(origin?: string): Promise<RegistryAlert[]> {
    if (origin !== undefined) {
      return this.ctx.storage.sql
        .exec<AlertRow>(
          "SELECT id, origin, message, created_at FROM alerts WHERE origin = ? ORDER BY id DESC LIMIT 100",
          origin
        )
        .toArray();
    }
    return this.ctx.storage.sql
      .exec<AlertRow>(
        "SELECT id, origin, message, created_at FROM alerts ORDER BY id DESC LIMIT 100"
      )
      .toArray();
  }

  async listPublicAlerts(): Promise<RegistryAlert[]> {
    return this.ctx.storage.sql
      .exec<AlertRow>(
        `SELECT id, origin, message, created_at
         FROM alerts
         WHERE origin NOT LIKE 'proof.driped.in/audit/%'
         ORDER BY id DESC
         LIMIT 100`
      )
      .toArray();
  }

  async ensureOrigin(origin: string): Promise<void> {
    const current = await this.getOrigin(origin);
    if (current !== undefined) return;
    const emptyRoot = rootFromLeaves([]);
    await this.updateOrigin(origin, 0n, emptyRoot);
  }
}
