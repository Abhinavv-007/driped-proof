import { DurableObject } from "cloudflare:workers";
import {
  RightEdge,
  encodeHex,
  formatCheckpoint,
  leafHash,
  parseCheckpoint,
  planTileWrites,
  signNote,
  type Hash
} from "@driped/proof";
import { originPath } from "./origins.js";
import { signingSeed } from "./keys.js";
import type { Env } from "./types.js";

const MAX_BATCH_ENTRIES = 4_096;
const MAX_BATCH_BYTES = 2 * 1024 * 1024;
const ALARM_DELAY_MS = 250;
const APPEND_TIMEOUT_MS = 25_000;

interface PoolRow {
  [key: string]: string | number | ArrayBuffer | null;
  seq: number;
  leaf_hash: ArrayBuffer;
  entry: ArrayBuffer;
}

interface LeafRow {
  [key: string]: string | number | ArrayBuffer | null;
  idx: string;
}

interface MetaRow {
  [key: string]: string | number | ArrayBuffer | null;
  value: string | ArrayBuffer;
}

function asBytes(value: Uint8Array | ArrayBuffer): Uint8Array {
  return value instanceof Uint8Array ? value.slice() : new Uint8Array(value);
}

export class Sequencer extends DurableObject<Env> {
  private readonly waiters = new Set<() => void>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS pool (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        leaf_hash BLOB NOT NULL UNIQUE,
        entry BLOB NOT NULL
      )
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS leaves (
        leaf_hash BLOB PRIMARY KEY,
        idx TEXT NOT NULL UNIQUE
      )
    `);
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL)"
    );
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('size', '0')");
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO meta (k, v) VALUES ('edge', ?)",
      new RightEdge().serialize()
    );
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('origin', '')");
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('checkpoint', '')");
  }

  async enqueue(origin: string, entries: Uint8Array[]): Promise<bigint[]> {
    const hashes = await this.insertEntries(origin, entries);
    if (hashes.some((hash) => this.leafIndex(hash) === undefined)) {
      await this.waitForIntegration(hashes);
    }
    return hashes.map((hash) => {
      const index = this.leafIndex(hash);
      if (index === undefined) throw new Error("Sequencer integration timed out");
      return index;
    });
  }

  async enqueueAsync(origin: string, entries: Uint8Array[]): Promise<string[]> {
    const hashes = await this.insertEntries(origin, entries);
    return hashes.map(encodeHex);
  }

  async testArmPostR2Fault(): Promise<void> {
    this.assertTestFaultEnabled("after-r2-writes");
    this.setMeta("test_fault_armed", "1");
    this.setMeta("test_alarm_deferred", "1");
  }

  async testArmRegistryUpdateFault(): Promise<void> {
    this.assertTestFaultEnabled("registry-update");
    this.setMeta("test_registry_fault_armed", "1");
    this.setMeta("test_alarm_deferred", "1");
  }

  async testRunAlarm(): Promise<string | null> {
    this.assertTestEnvironment();
    try {
      await this.alarm();
      return null;
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
  }

  async testReleaseAlarmRetry(): Promise<void> {
    this.assertTestEnvironment();
    this.setMeta("test_alarm_deferred", "0");
    await this.ctx.storage.setAlarm(Date.now());
  }

  private assertTestFaultEnabled(fault: string): void {
    if (!this.testFaultEnabled(fault)) {
      throw new Error("Sequencer test fault hooks are disabled");
    }
  }

  private assertTestEnvironment(): void {
    if (this.env.ENVIRONMENT !== "test") throw new Error("Sequencer test hooks are disabled");
  }

  private testFaultEnabled(fault: string): boolean {
    return (
      this.env.ENVIRONMENT === "test" && (this.env.TEST_FAULT ?? "").split(",").includes(fault)
    );
  }

  private testAlarmDeferred(): boolean {
    return this.env.ENVIRONMENT === "test" && this.metaText("test_alarm_deferred") === "1";
  }

  private async updateRegistry(origin: string, size: bigint, root: Uint8Array): Promise<void> {
    if (
      this.testFaultEnabled("registry-update") &&
      this.metaText("test_registry_fault_armed") === "1"
    ) {
      this.ctx.storage.sql.exec("DELETE FROM meta WHERE k = ?", "test_registry_fault_armed");
      throw new Error("Injected test fault before registry update");
    }
    await this.registry().updateOrigin(origin, size, root);
  }

  private async insertEntries(origin: string, entries: Uint8Array[]): Promise<Hash[]> {
    originPath(origin);
    if (entries.length === 0) return [];
    const configuredOrigin = this.metaText("origin");
    if (configuredOrigin !== "" && configuredOrigin !== origin) {
      throw new Error("Sequencer Durable Object is already assigned to another origin");
    }
    const hashes = entries.map((entry) => leafHash(entry));
    this.ctx.storage.transactionSync(() => {
      if (configuredOrigin === "") this.setMeta("origin", origin);
      for (let index = 0; index < entries.length; index += 1) {
        const entry = entries[index];
        const hash = hashes[index];
        if (entry === undefined || hash === undefined) continue;
        if (this.leafIndex(hash) !== undefined) continue;
        this.ctx.storage.sql.exec(
          "INSERT OR IGNORE INTO pool (leaf_hash, entry) VALUES (?, ?)",
          hash,
          entry
        );
      }
    });

    if (hashes.some((hash) => this.leafIndex(hash) === undefined)) await this.scheduleAlarm();
    return hashes;
  }

  async alarm(): Promise<void> {
    try {
      await this.reconcilePublishedCheckpoint();
      await this.integrateBatch();
    } catch (error) {
      if (!this.testAlarmDeferred()) {
        await this.ctx.storage.setAlarm(Date.now() + ALARM_DELAY_MS);
      }
      throw error;
    }
  }

  private async scheduleAlarm(): Promise<void> {
    if (this.testAlarmDeferred()) return;
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + ALARM_DELAY_MS);
    }
  }

  private async waitForIntegration(hashes: readonly Hash[]): Promise<void> {
    const deadline = Date.now() + APPEND_TIMEOUT_MS;
    while (hashes.some((hash) => this.leafIndex(hash) === undefined)) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await new Promise<void>((resolve) => {
        const finish = (): void => {
          clearTimeout(timeout);
          this.waiters.delete(finish);
          resolve();
        };
        const timeout = setTimeout(finish, remaining);
        this.waiters.add(finish);
      });
    }
    if (hashes.some((hash) => this.leafIndex(hash) === undefined)) {
      throw new Error("Sequencer integration timed out");
    }
  }

  private wakeWaiters(): void {
    for (const wake of [...this.waiters]) wake();
  }

  private metaValue(key: string): string | ArrayBuffer | undefined {
    return this.ctx.storage.sql
      .exec<MetaRow>("SELECT v AS value FROM meta WHERE k = ?", key)
      .toArray()[0]?.value;
  }

  private metaText(key: string): string {
    const value = this.metaValue(key);
    return typeof value === "string" ? value : "";
  }

  private metaBytes(key: string): Uint8Array {
    const value = this.metaValue(key);
    if (value instanceof ArrayBuffer) return asBytes(value);
    throw new Error(`Sequencer metadata is missing: ${key}`);
  }

  private setMeta(key: string, value: string | Uint8Array): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      value
    );
  }

  private leafIndex(hash: Uint8Array): bigint | undefined {
    const row = this.ctx.storage.sql
      .exec<LeafRow>("SELECT idx FROM leaves WHERE leaf_hash = ?", hash)
      .toArray()[0];
    return row === undefined ? undefined : BigInt(row.idx);
  }

  private async reconcilePublishedCheckpoint(): Promise<void> {
    const origin = this.metaText("origin");
    const signedCheckpoint = this.metaText("checkpoint");
    if (origin === "" || signedCheckpoint === "") return;
    const path = `${originPath(origin)}/checkpoint`;
    const stored = await this.env.TILES.get(path);
    const storedText = stored === null ? "" : new TextDecoder().decode(await stored.arrayBuffer());
    const checkpoint = parseCheckpoint(signedCheckpoint);
    if (storedText !== signedCheckpoint) {
      await this.env.TILES.put(path, signedCheckpoint, {
        httpMetadata: { cacheControl: "public, max-age=2, no-transform" }
      });
    }
    const registered = await this.registry().getOrigin(origin);
    if (registered === undefined || registered.size < checkpoint.size) {
      await this.updateRegistry(origin, checkpoint.size, checkpoint.root);
      this.wakeWaiters();
    }
  }

  private async integrateBatch(): Promise<void> {
    const origin = this.metaText("origin");
    if (origin === "") return;
    const configuredBatchSize = Number(this.env.TEST_MAX_BATCH_ENTRIES);
    const batchSize =
      this.env.ENVIRONMENT === "test" &&
      this.env.TEST_MAX_BATCH_ORIGIN === origin &&
      Number.isSafeInteger(configuredBatchSize) &&
      configuredBatchSize > 0
        ? Math.min(configuredBatchSize, MAX_BATCH_ENTRIES)
        : MAX_BATCH_ENTRIES;
    const rows = this.ctx.storage.sql
      .exec<PoolRow>("SELECT seq, leaf_hash, entry FROM pool ORDER BY seq LIMIT ?", batchSize)
      .toArray();
    if (rows.length === 0) return;

    const batch: PoolRow[] = [];
    let batchBytes = 0;
    for (const row of rows) {
      const entryLength = row.entry.byteLength;
      if (batch.length > 0 && batchBytes + entryLength > MAX_BATCH_BYTES) break;
      batch.push(row);
      batchBytes += entryLength;
    }
    if (batch.length === 0) return;

    const oldSize = BigInt(this.metaText("size"));
    const edge = RightEdge.deserialize(this.metaBytes("edge"));
    if (edge.size !== oldSize) throw new Error("Sequencer compact-range size is inconsistent");
    const entries = batch.map((row) => asBytes(row.entry));
    const hashes = entries.map((entry) => leafHash(entry));
    const prefix = originPath(origin);
    const tileWrites = await planTileWrites(
      oldSize,
      async (path) => {
        const object = await this.env.TILES.get(`${prefix}/${path}`);
        return object === null ? null : asBytes(await object.arrayBuffer());
      },
      hashes,
      entries
    );

    for (const [path, bytes] of tileWrites) {
      await this.env.TILES.put(`${prefix}/${path}`, bytes, {
        httpMetadata: { cacheControl: "public, max-age=31536000, immutable" }
      });
    }

    if (this.testFaultEnabled("after-r2-writes") && this.metaText("test_fault_armed") === "1") {
      this.ctx.storage.sql.exec("DELETE FROM meta WHERE k = ?", "test_fault_armed");
      throw new Error("Injected test fault after R2 tile writes");
    }

    for (const hash of hashes) edge.append(hash);
    const newSize = edge.size;
    const root = edge.root();
    const signedCheckpoint = signNote(
      formatCheckpoint({ origin, size: newSize, root, extensions: [] }),
      origin,
      signingSeed(origin, this.env)
    );
    const serializedEdge = edge.serialize();
    const lastSeq = batch[batch.length - 1]?.seq;
    if (lastSeq === undefined) return;

    this.ctx.storage.transactionSync(() => {
      this.setMeta("edge", serializedEdge);
      this.setMeta("size", newSize.toString());
      this.setMeta("checkpoint", signedCheckpoint);
      for (let index = 0; index < batch.length; index += 1) {
        const row = batch[index];
        if (row === undefined) continue;
        this.ctx.storage.sql.exec(
          "INSERT INTO leaves (leaf_hash, idx) VALUES (?, ?)",
          row.leaf_hash,
          (oldSize + BigInt(index)).toString()
        );
      }
      this.ctx.storage.sql.exec("DELETE FROM pool WHERE seq <= ?", lastSeq);
    });

    await this.env.TILES.put(`${prefix}/checkpoint`, signedCheckpoint, {
      httpMetadata: { cacheControl: "public, max-age=2, no-transform" }
    });
    await this.updateRegistry(origin, newSize, root);
    this.wakeWaiters();

    const remaining = this.ctx.storage.sql
      .exec<{ count: number }>("SELECT COUNT(*) AS count FROM pool")
      .toArray()[0]?.count;
    if ((remaining ?? 0) > 0) await this.ctx.storage.setAlarm(Date.now() + ALARM_DELAY_MS);
  }

  private registry(): DurableObjectStub<import("./registry.js").Registry> {
    const id = this.env.REGISTRY.idFromName("registry");
    return this.env.REGISTRY.get(id);
  }
}
