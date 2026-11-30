import { commit, jcsBytes, verifyReceipt, type Receipt } from "@driped/proof";
import { parseApiKey } from "./key.js";

export const MAX_AUDIT_EXPORT_BYTES = 250 * 1024 * 1024;
const MAX_BATCH_SIZE = 100;
const MAX_BATCH_BYTES = 900 * 1024;
const EVENT_KEYS = new Set([
  "id",
  "actor",
  "action",
  "resource",
  "ts",
  "subject",
  "source",
  "seq",
  "meta"
]);
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;

export interface AuditEvent {
  actor: string;
  action: string;
  resource: string;
  ts: number;
  subject?: string;
  source?: string;
  seq?: number;
  meta?: Record<string, unknown>;
  id?: string;
}

export interface CommitNotice {
  event: AuditEvent;
  salt: Uint8Array;
  c: string;
  id: string;
}

export interface DripedAuditOptions {
  apiKey: string;
  log: string;
  baseUrl?: string;
  mode: "hosted" | "commit";
  source?: string;
  heartbeatMs?: number;
  maxBuffer?: number;
  onCommit?: (notice: CommitNotice) => void;
  onError?: (error: Error) => void;
  fetchImpl?: typeof fetch;
  random?: () => number;
  sleep?: (milliseconds: number) => Promise<void>;
}

export class BufferFullError extends Error {
  constructor() {
    super("Driped Audit buffer is full");
    this.name = "BufferFullError";
  }
}

interface Pending {
  id: string;
  event: AuditEvent;
  c?: string;
  appended: Promise<void>;
  resolve(): void;
  reject(error: Error): void;
}

export interface AuditHandle {
  id: string;
  final(): Promise<Receipt>;
}

const sleepDefault = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function errorOf(error: unknown): Error {
  return error instanceof Error ? error : new Error("Audit request failed");
}

function snapshotEvent(input: AuditEvent): AuditEvent {
  const seen = new WeakSet<object>();
  const validate = (value: unknown): void => {
    if (typeof value === "bigint") throw new TypeError("BigInt is not JSON-compatible");
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new TypeError("Non-finite numbers are not JSON-compatible");
    }
    if (value === null || typeof value !== "object" || seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) validate(item);
    } else {
      for (const key of Object.keys(value)) validate((value as Record<string, unknown>)[key]);
    }
  };
  validate(input);
  const json = JSON.stringify(input);
  if (json === undefined) throw new TypeError("Audit event is not JSON-compatible");
  return JSON.parse(new TextDecoder().decode(jcsBytes(JSON.parse(json)))) as AuditEvent;
}

function validString(value: unknown, maximum: number, required = false): boolean {
  if (value === undefined && !required) return true;
  return typeof value === "string" && value.length > 0 && value.length <= maximum;
}

function validOptionalSequence(value: unknown): boolean {
  return value === undefined || (Number.isSafeInteger(value) && (value as number) >= 0);
}

function validateEvent(event: AuditEvent): void {
  const value = event as unknown as Record<string, unknown>;
  if (
    Object.keys(value).some((key) => !EVENT_KEYS.has(key)) ||
    !validString(value.actor, 256, true) ||
    !validString(value.action, 128, true) ||
    !validString(value.resource, 512, true) ||
    !Number.isSafeInteger(value.ts) ||
    (value.ts as number) < 0 ||
    !validString(value.subject, 256) ||
    !validString(value.source, 64) ||
    !validOptionalSequence(value.seq) ||
    (value.id !== undefined && (typeof value.id !== "string" || !UUID_V4.test(value.id)))
  ) {
    throw new TypeError("Invalid Audit event");
  }
  if (
    value.meta !== undefined &&
    (value.meta === null ||
      typeof value.meta !== "object" ||
      Array.isArray(value.meta) ||
      jcsBytes(value.meta).length > 8192)
  ) {
    throw new TypeError("Invalid Audit event");
  }
}

class PermanentRequestError extends Error {}

function retryDelay(response: Response | undefined, attempt: number, random: () => number): number {
  const header = response?.headers.get("retry-after");
  if (header !== null && header !== undefined && /^\d+(?:\.\d+)?$/u.test(header)) {
    return Math.min(60_000, Number(header) * 1000);
  }
  if (header !== null && header !== undefined) {
    const timestamp = Date.parse(header);
    if (Number.isFinite(timestamp)) {
      return Math.max(0, Math.min(60_000, timestamp - Date.now()));
    }
  }
  return Math.floor(random() * Math.min(30_000, 250 * 2 ** attempt));
}

export class DripedAudit {
  private readonly baseUrl: string;
  private readonly buffer: Pending[] = [];
  private pendingCount = 0;
  private readonly source: string | undefined;
  private readonly maxBuffer: number;
  private readonly fetcher: typeof fetch;
  private readonly random: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly onCommit: DripedAuditOptions["onCommit"];
  private readonly onError: DripedAuditOptions["onError"];
  private sequence = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private heartbeat: ReturnType<typeof setInterval> | undefined;
  private flushing: Promise<void> | null = null;
  private closed = false;
  private readonly key: string;
  private readonly logId: string;
  private readonly mode: "hosted" | "commit";

  constructor(options: DripedAuditOptions) {
    if (parseApiKey(options.apiKey) === null) throw new TypeError("Invalid Driped Audit API key");
    if (!/^[a-z0-9][a-z0-9-]{7,62}$/u.test(options.log)) throw new TypeError("Invalid log ID");
    this.key = options.apiKey;
    this.logId = options.log;
    this.mode = options.mode;
    this.baseUrl = (options.baseUrl ?? "https://audit-api.abhnv.in").replace(/\/+$/u, "");
    this.source = options.source;
    this.maxBuffer = options.maxBuffer ?? 10_000;
    this.fetcher = options.fetchImpl ?? fetch;
    this.random = options.random ?? Math.random;
    this.sleep = options.sleep ?? sleepDefault;
    this.onCommit = options.onCommit;
    this.onError = options.onError;
    if (!Number.isSafeInteger(this.maxBuffer) || this.maxBuffer < 1)
      throw new TypeError("Invalid maxBuffer");
    const heartbeatMs = options.heartbeatMs ?? 300_000;
    if (!Number.isSafeInteger(heartbeatMs) || heartbeatMs < 1)
      throw new TypeError("Invalid heartbeatMs");
    if (this.source !== undefined) {
      const heartbeat = () => {
        try {
          this.log({
            actor: "driped-audit-sdk",
            action: "audit.heartbeat",
            resource: this.source!,
            ts: Date.now()
          });
        } catch (error) {
          this.onError?.(errorOf(error));
        }
      };
      heartbeat();
      this.heartbeat = setInterval(heartbeat, heartbeatMs);
      this.heartbeat.unref?.();
    }
  }

  log(input: AuditEvent): AuditHandle {
    if (this.closed) throw new Error("Driped Audit client is closed");
    if (this.pendingCount >= this.maxBuffer) throw new BufferFullError();
    if (input === null || typeof input !== "object" || Array.isArray(input)) {
      throw new TypeError("Invalid Audit event");
    }
    const id = input.id === undefined ? crypto.randomUUID() : input.id;
    const nextSequence = this.sequence + 1;
    const supplied: AuditEvent = {
      ...input,
      ...(this.source === undefined ? {} : { source: this.source, seq: nextSequence }),
      id
    };
    const event = snapshotEvent(supplied);
    validateEvent(event);
    const result = this.mode === "commit" ? commit(event) : undefined;
    if (result !== undefined) {
      if (!/^[0-9a-f]{64}$/u.test(result.c)) throw new TypeError("Invalid Audit commitment");
      this.onCommit?.({ event, salt: result.salt, c: result.c, id });
    }
    if (this.source !== undefined) this.sequence = nextSequence;
    let resolve!: () => void;
    let reject!: (error: Error) => void;
    const appended = new Promise<void>((yes, no) => {
      resolve = yes;
      reject = no;
    });
    void appended.catch(() => undefined);
    const pending: Pending = {
      id,
      event,
      ...(result === undefined ? {} : { c: result.c }),
      appended,
      resolve,
      reject
    };
    this.buffer.push(pending);
    this.pendingCount += 1;
    if (this.buffer.length >= MAX_BATCH_SIZE) this.flushInBackground();
    else this.schedule();
    return {
      id,
      final: async () => {
        await this.flush();
        await appended;
        return this.receipt(pending);
      }
    };
  }

  private schedule(): void {
    if (this.timer !== undefined || this.closed) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.flushInBackground();
    }, 1000);
    this.timer.unref?.();
  }

  private flushInBackground(): void {
    void this.flush().catch((error: unknown) => this.reportError(errorOf(error)));
  }

  private reportError(error: Error): void {
    try {
      this.onError?.(error);
    } catch {
      return;
    }
  }

  private serializedBody(batch: readonly Pending[]): string {
    const items = batch.map((item) =>
      this.mode === "hosted"
        ? item.event
        : {
            id: item.id,
            c: item.c,
            t: item.event.ts,
            ...(item.event.source === undefined ? {} : { source: item.event.source }),
            ...(item.event.seq === undefined ? {} : { seq: item.event.seq })
          }
    );
    return JSON.stringify({ events: items });
  }

  async flush(): Promise<void> {
    if (this.flushing !== null) return this.flushing;
    this.flushing = this.flushPending();
    try {
      await this.flushing;
    } finally {
      this.flushing = null;
    }
  }

  private async flushPending(): Promise<void> {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    while (this.buffer.length > 0) {
      const batch: Pending[] = [];
      while (this.buffer.length > 0 && batch.length < MAX_BATCH_SIZE) {
        const next = this.buffer[0];
        if (next === undefined) break;
        const candidate = [...batch, next];
        if (new TextEncoder().encode(this.serializedBody(candidate)).length > MAX_BATCH_BYTES) {
          if (batch.length > 0) break;
          this.buffer.shift();
          const failure = new Error("Audit event exceeds the maximum request body size");
          next.reject(failure);
          this.reportError(failure);
          this.pendingCount -= 1;
          continue;
        }
        batch.push(next);
        this.buffer.shift();
      }
      if (batch.length === 0) continue;
      try {
        await this.append(batch);
        batch.forEach((item) => item.resolve());
      } catch (error) {
        const failure = errorOf(error);
        batch.forEach((item) => item.reject(failure));
        this.reportError(failure);
      } finally {
        this.pendingCount -= batch.length;
      }
    }
  }

  private async append(batch: Pending[]): Promise<void> {
    const body = this.serializedBody(batch);
    const url = `${this.baseUrl}/v1/logs/${encodeURIComponent(this.logId)}/events`;
    let last = new Error("Audit append failed");
    for (let attempt = 0; attempt < 6; attempt += 1) {
      let response: Response | undefined;
      try {
        response = await this.fetcher(url, {
          method: "POST",
          headers: { authorization: `Bearer ${this.key}`, "content-type": "application/json" },
          body
        });
        if (response.status === 202) return;
        if (response.status !== 429 && response.status >= 400 && response.status < 500) {
          throw new PermanentRequestError(`Audit append failed: ${response.status}`);
        }
        last = new Error(`Audit append failed: ${response.status}`);
      } catch (error) {
        if (error instanceof PermanentRequestError) throw error;
        last = errorOf(error);
      }
      if (attempt < 5) await this.sleep(retryDelay(response, attempt, this.random));
    }
    throw last;
  }

  private async receipt(item: Pending): Promise<Receipt> {
    const headers = { authorization: `Bearer ${this.key}` };
    const prefix = `${this.baseUrl}/v1/logs/${encodeURIComponent(this.logId)}`;
    const keyResponse = await this.fetcher(`${prefix}/key`, { headers });
    if (!keyResponse.ok) throw new Error(`Log key lookup failed: ${keyResponse.status}`);
    const key = (await keyResponse.json()) as { origin?: unknown; key?: unknown };
    if (typeof key.origin !== "string" || typeof key.key !== "string")
      throw new Error("Invalid log key response");
    for (let attempt = 0; ; attempt += 1) {
      const response = await this.fetcher(
        `${prefix}/events/${encodeURIComponent(item.id)}/receipt`,
        { headers }
      );
      if (response.status === 202) {
        await this.sleep(retryDelay(undefined, Math.min(attempt, 7), this.random));
        continue;
      }
      if (!response.ok) throw new Error(`Receipt lookup failed: ${response.status}`);
      const value = (await response.json()) as Receipt;
      const checked = verifyReceipt(value, [key.key], {
        expectedOrigin: key.origin,
        ...(item.c === undefined ? {} : { expectedCommitment: item.c })
      });
      if (!checked.ok) throw new Error(`Receipt verification failed: ${checked.reason}`);
      return value;
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.heartbeat !== undefined) clearInterval(this.heartbeat);
    if (this.timer !== undefined) clearTimeout(this.timer);
    await this.flush();
  }
}

export { parseApiKey } from "./key.js";
