import { DurableObject } from "cloudflare:workers";
import {
  createAggregateAccumulator,
  ballotTracker,
  ballotTrackerDigest,
  decodeElementHex,
  encodeElementHex,
  jointElectionKey,
  manifestHash,
  recoverOptionTally,
  validateCredentialKeys,
  validateManifest,
  verifyBallot,
  verifyPartialDecryption,
  verifyResultTotals,
  verifyTrusteeCommit,
  trusteeVerificationKey
} from "@driped/ballot-crypto";
import type {
  Ballot,
  BallotManifest,
  PartialDecryptionBody,
  TrusteeCommit
} from "@driped/ballot-crypto";

const PROOF_HOST = "proof.abhnv.in";
import {
  decodeBase64,
  decodeEntry,
  decodeHex,
  encodeBase64,
  encodeEntry,
  encodeHex,
  equalBytes,
  jcs,
  jcsBytes,
  parseCheckpoint,
  type Receipt
} from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import type { Env } from "./types.js";
import { hasExactKeys, integer, isRecord } from "./validation.js";

const textEncoder = new TextEncoder();
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/u;
const CREDENTIAL_PATTERN = /^[0-9a-f]{64}$/u;
const MAX_BODY_BYTES = 65_536;
const MAX_CREDENTIAL_CHUNK = 1_000;
const ENTRY_PAGE_SIZE = 256;

type TokenRole = "organizer" | "trustee" | "credential";

export interface TokenDigest {
  role: TokenRole;
  index: number;
  digest: string;
}

export type RoomResult<T> =
  { ok: true; status: number; value: T } | { ok: false; status: number; error: string };

export interface EntryResponse {
  index: number;
  receipt: Receipt;
}

export interface CastResponse extends EntryResponse {
  tracker: string;
  checkpoint: string;
}

interface RoomCounts {
  trusteeCommits: number;
  trusteeShares: number;
  credentialChunks: number;
  credentials: number;
  casts: number;
  partialDecryptions: number;
}

interface ElectionSummary {
  manifest: BallotManifest;
  status: string;
  counts: RoomCounts;
  checkpoint: string | null;
  origin: string;
  verifierKey: string;
  logPending: boolean;
}

interface BoardEntry {
  index: number;
  kind: string;
  t: number;
  body: unknown;
}

interface AggregateItem {
  q: string;
  o: string;
  A: string;
  B: string;
}

type SqlValue = string | number | ArrayBuffer | null;

interface MetaRow {
  [key: string]: SqlValue;
  value: string;
}

interface TokenRow {
  [key: string]: SqlValue;
  role: string;
  idx: number;
  digest: ArrayBuffer;
}

interface CountRow {
  [key: string]: SqlValue;
  count: number;
}

interface EntryRow {
  [key: string]: SqlValue;
  idx: number;
  kind: string;
  entry: ArrayBuffer;
  body: string;
  receipt: string;
  credential: string | null;
  tracker: string | null;
  raw_digest: ArrayBuffer | null;
}

interface PendingRow {
  [key: string]: SqlValue;
  id: number;
  kind: string;
  entry: ArrayBuffer;
  body: string;
  credential: string | null;
  tracker: string | null;
  raw_digest: ArrayBuffer | null;
  complete_phase: string | null;
}

interface LastCastRow {
  [key: string]: SqlValue;
  idx: number;
  tracker: string;
  body: string;
  raw_digest: ArrayBuffer;
  receipt: string;
}

interface TrackerRow {
  [key: string]: SqlValue;
  idx: number;
  credential: string;
  raw_digest: ArrayBuffer;
  receipt: string;
}

class RoomFailure extends Error {
  constructor(
    readonly status: number,
    readonly code: string
  ) {
    super(code);
  }
}

function fail(status: number, code: string): never {
  throw new RoomFailure(status, code);
}

function isLogUnavailable(error: unknown): boolean {
  return error instanceof RoomFailure && error.status === 503 && error.code === "log_unavailable";
}

function resultOf<T>(value: T, status = 200): RoomResult<T> {
  return { ok: true, status, value };
}

function failedResult<T>(error: unknown): RoomResult<T> {
  if (error instanceof RoomFailure) {
    return { ok: false, status: error.status, error: error.code };
  }
  return { ok: false, status: 500, error: "internal_error" };
}

function exactBody(value: unknown, keys: readonly string[], code = "invalid_body") {
  if (!isRecord(value) || !hasExactKeys(value, keys)) fail(400, code);
  return value;
}

function asBytes(value: Uint8Array | ArrayBuffer): Uint8Array {
  return value instanceof Uint8Array ? value.slice() : new Uint8Array(value);
}

function originFor(id: string): string {
  return `${PROOF_HOST}/ballot/${id}`;
}

function verifyShareBody(value: unknown, manifest: BallotManifest, trusteeIndex: number): void {
  const body = exactBody(value, ["index", "shares"], "invalid_shares");
  if (
    !integer(body.index, 1) ||
    body.index !== trusteeIndex ||
    !Array.isArray(body.shares) ||
    body.shares.length !== manifest.trustees.n - 1
  ) {
    fail(422, "invalid_shares");
  }
  let previous = 0;
  for (const share of body.shares) {
    if (
      !isRecord(share) ||
      !hasExactKeys(share, ["to", "R", "ct"]) ||
      !integer(share.to, 1) ||
      share.to > manifest.trustees.n ||
      share.to === trusteeIndex ||
      share.to <= previous ||
      typeof share.R !== "string" ||
      typeof share.ct !== "string"
    ) {
      fail(422, "invalid_shares");
    }
    try {
      decodeElementHex(share.R, true);
      const ciphertext = decodeBase64(share.ct);
      if (ciphertext.length !== 48 || encodeBase64(ciphertext) !== share.ct) {
        fail(422, "invalid_shares");
      }
    } catch {
      fail(422, "invalid_shares");
    }
    previous = share.to;
  }
}

function verifyPartialShape(
  value: unknown,
  manifest: BallotManifest,
  trusteeIndex: number
): PartialDecryptionBody {
  const body = exactBody(value, ["index", "decryptions"], "invalid_partial");
  const expectedCount = manifest.questions.reduce(
    (sum, question) => sum + question.options.length,
    0
  );
  if (
    !integer(body.index, 1) ||
    body.index !== trusteeIndex ||
    !Array.isArray(body.decryptions) ||
    body.decryptions.length !== expectedCount
  ) {
    fail(422, "invalid_partial");
  }
  let cursor = 0;
  for (const question of manifest.questions) {
    for (const option of question.options) {
      const item = body.decryptions[cursor];
      if (
        !isRecord(item) ||
        !hasExactKeys(item, ["q", "o", "D", "proof"]) ||
        item.q !== question.id ||
        item.o !== option.id ||
        typeof item.D !== "string" ||
        !CREDENTIAL_PATTERN.test(item.D) ||
        !isRecord(item.proof) ||
        !hasExactKeys(item.proof, ["c", "u"]) ||
        typeof item.proof.c !== "string" ||
        !CREDENTIAL_PATTERN.test(item.proof.c) ||
        typeof item.proof.u !== "string" ||
        !CREDENTIAL_PATTERN.test(item.proof.u)
      ) {
        fail(422, "invalid_partial");
      }
      cursor += 1;
    }
  }
  return body as unknown as PartialDecryptionBody;
}

function parseJson<T>(text: string): T {
  return JSON.parse(text) as T;
}

export class ElectionRoom extends DurableObject<Env> {
  private transitionQueue: Promise<unknown> = Promise.resolve();
  private pendingQueue: Promise<unknown> = Promise.resolve();
  private closingInProgress = false;
  private readonly credentialQueues = new Map<string, Promise<unknown>>();
  private readonly inFlightCasts = new Set<Promise<CastResponse>>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      )
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS tokens (
        role TEXT NOT NULL,
        idx INTEGER NOT NULL,
        digest BLOB NOT NULL,
        PRIMARY KEY (role, idx)
      )
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS entries (
        idx INTEGER PRIMARY KEY,
        kind TEXT NOT NULL,
        entry BLOB NOT NULL,
        body TEXT NOT NULL,
        receipt TEXT NOT NULL,
        credential TEXT,
        tracker TEXT,
        raw_digest BLOB
      )
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS pending (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        entry BLOB NOT NULL,
        body TEXT NOT NULL,
        credential TEXT,
        tracker TEXT,
        raw_digest BLOB,
        complete_phase TEXT
      )
    `);
    const entryColumns = this.ctx.storage.sql
      .exec<{ [key: string]: SqlValue; name: string }>("PRAGMA table_info(entries)")
      .toArray()
      .map((column) => column.name);
    if (!entryColumns.includes("raw_digest")) {
      this.ctx.storage.sql.exec("ALTER TABLE entries ADD COLUMN raw_digest BLOB");
    }
    if (entryColumns.includes("raw_body")) {
      let cursor = -1;
      while (true) {
        const legacyRows = this.ctx.storage.sql
          .exec<{ [key: string]: SqlValue; idx: number; raw_body: ArrayBuffer }>(
            "SELECT idx, raw_body FROM entries WHERE idx > ? AND raw_body IS NOT NULL AND raw_digest IS NULL ORDER BY idx LIMIT 256",
            cursor
          )
          .toArray();
        if (legacyRows.length === 0) break;
        this.ctx.storage.transactionSync(() => {
          for (const row of legacyRows) {
            this.ctx.storage.sql.exec(
              "UPDATE entries SET raw_digest = ?, raw_body = NULL WHERE idx = ?",
              sha256(asBytes(row.raw_body)),
              row.idx
            );
          }
        });
        cursor = legacyRows.at(-1)?.idx ?? cursor;
      }
    }
    this.ctx.storage.sql.exec(
      "CREATE UNIQUE INDEX IF NOT EXISTS entries_tracker ON entries (tracker) WHERE tracker IS NOT NULL"
    );
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS credentials (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT NOT NULL UNIQUE,
        chunk INTEGER NOT NULL
      )
    `);
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS rate_events (scope TEXT NOT NULL, key TEXT NOT NULL, created_at INTEGER NOT NULL)"
    );
    this.ctx.storage.sql.exec(
      "CREATE INDEX IF NOT EXISTS rate_events_lookup ON rate_events (scope, key, created_at)"
    );
  }

  async isInitialized(): Promise<boolean> {
    return this.hasReservation();
  }

  private hasReservation(): boolean {
    let reserved = false;
    this.ctx.storage.transactionSync(() => {
      const hasManifest = this.metaValue("manifest") !== undefined;
      const tokenCount =
        this.ctx.storage.sql.exec<CountRow>("SELECT COUNT(*) AS count FROM tokens").toArray()[0]
          ?.count ?? 0;
      reserved = hasManifest || tokenCount > 0;
    });
    return reserved;
  }

  private rollbackInitialization(): void {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM pending WHERE kind = 'ballot.manifest'");
      this.ctx.storage.sql.exec("DELETE FROM tokens");
      this.ctx.storage.sql.exec("DELETE FROM meta WHERE key IN ('manifest', 'origin', 'phase')");
    });
  }

  initialize(
    manifestInput: unknown,
    tokens: TokenDigest[],
    throwAfterPublish = false,
    throwBeforePublish = false
  ): Promise<RoomResult<null>> {
    return this.execute(() =>
      this.withTransition(async () => {
        if (this.hasReservation()) fail(409, "id_taken");
        try {
          validateManifest(manifestInput);
        } catch {
          fail(400, "invalid_manifest");
        }
        const manifest = manifestInput as BallotManifest;
        this.validateTokenDigests(tokens, manifest.trustees.n);
        const origin = originFor(manifest.id);
        try {
          await this.appendEvent(
            origin,
            "ballot.manifest",
            manifest,
            { throwAfterPublish, throwBeforePublish },
            () => {
              this.setMeta("manifest", jcs(manifest));
              this.setMeta("origin", origin);
              this.setMeta("phase", "setup");
              for (const token of tokens) {
                this.ctx.storage.sql.exec(
                  "INSERT INTO tokens (role, idx, digest) VALUES (?, ?, ?)",
                  token.role,
                  token.index,
                  decodeHex(token.digest)
                );
              }
            }
          );
        } catch (error) {
          if (error instanceof RoomFailure && error.code === "storage_quota_reached") {
            this.rollbackInitialization();
          }
          throw error;
        }
        return null;
      }, false)
    );
  }

  trusteeCommit(token: string | null, input: unknown): Promise<RoomResult<EntryResponse>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        const trusteeIndex = this.authorize(token, "trustee");
        const phase = this.phase();
        if (phase !== "setup" || this.countKind("ballot.trustee-shares") > 0) {
          fail(409, "state_conflict");
        }
        if (!verifyTrusteeCommit(manifest, input)) fail(422, "invalid_commitment");
        if (input.index !== trusteeIndex) fail(409, "trustee_index");
        if (this.findCommit(input.index) !== undefined) fail(409, "duplicate_commit");
        const commits = [...this.trusteeCommits(), input];
        if (commits.length === manifest.trustees.n && jointElectionKey(commits).is0()) {
          fail(422, "degenerate_key");
        }
        return this.appendEvent(this.origin(), "ballot.trustee-commit", input);
      })
    );
  }

  trusteeShares(token: string | null, input: unknown): Promise<RoomResult<EntryResponse>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        const trusteeIndex = this.authorize(token, "trustee");
        const phase = this.phase();
        if (
          phase !== "setup" ||
          this.countKind("ballot.trustee-commit") !== manifest.trustees.n ||
          this.countKind("ballot.credentials") > 0
        ) {
          fail(409, "state_conflict");
        }
        verifyShareBody(input, manifest, trusteeIndex);
        if (this.findIndexed("ballot.trustee-shares", trusteeIndex) !== undefined) {
          fail(409, "duplicate_shares");
        }
        return this.appendEvent(this.origin(), "ballot.trustee-shares", input);
      })
    );
  }

  credentials(token: string | null, input: unknown): Promise<RoomResult<EntryResponse>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        this.authorize(token, "credential");
        if (
          this.phase() !== "setup" ||
          this.countKind("ballot.trustee-shares") !== manifest.trustees.n
        ) {
          fail(409, "state_conflict");
        }
        const body = exactBody(input, ["chunk", "of", "keys"], "invalid_credentials");
        if (
          !integer(body.chunk) ||
          !integer(body.of, 1) ||
          body.of > manifest.voters ||
          !Array.isArray(body.keys) ||
          body.keys.length < 1 ||
          body.keys.length > this.credentialChunkLimit() ||
          body.keys.some((key) => typeof key !== "string" || !CREDENTIAL_PATTERN.test(key))
        ) {
          fail(422, "invalid_credentials");
        }
        const expectedChunk = this.countKind("ballot.credentials");
        const firstChunk =
          expectedChunk === 0
            ? undefined
            : this.ctx.storage.sql
                .exec<EntryRow>(
                  "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries WHERE kind = 'ballot.credentials' ORDER BY idx LIMIT 1"
                )
                .toArray()[0];
        const previousOf =
          firstChunk === undefined ? undefined : parseJson<{ of: number }>(firstChunk.body).of;
        if (
          body.chunk !== expectedChunk ||
          (previousOf !== undefined && body.of !== previousOf) ||
          body.chunk >= body.of
        ) {
          fail(409, "credential_chunk_order");
        }
        const keys = body.keys as string[];
        for (let index = 1; index < keys.length; index += 1) {
          if ((keys[index - 1] ?? "") >= (keys[index] ?? "")) {
            fail(422, "invalid_credentials");
          }
        }
        const previousKey = this.lastCredentialKey();
        if (previousKey !== undefined && previousKey >= (keys[0] ?? "")) {
          fail(422, "invalid_credentials");
        }
        const currentCount = this.countCredentials();
        const nextCount = currentCount + keys.length;
        if (nextCount > manifest.voters) fail(422, "credentials_invalid");
        const finalChunk = body.chunk === body.of - 1;
        if (nextCount + (body.of - body.chunk - 1) > manifest.voters) {
          fail(422, "credentials_invalid");
        }
        if (finalChunk && nextCount !== manifest.voters) fail(422, "credentials_invalid");
        const allKeys = [...this.credentialKeys(), ...keys];
        if (finalChunk && !validateCredentialKeys(allKeys, manifest.voters)) {
          fail(422, "invalid_credentials");
        }
        return this.appendEvent(this.origin(), "ballot.credentials", input, {}, () => {
          for (const key of keys) {
            this.ctx.storage.sql.exec(
              "INSERT INTO credentials (key, chunk) VALUES (?, ?)",
              key,
              body.chunk as number
            );
          }
        });
      })
    );
  }

  open(
    token: string | null,
    input: unknown,
    throwAfterPublish = false,
    throwBeforePublish = false
  ): Promise<RoomResult<EntryResponse>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        this.authorize(token, "organizer");
        const body = exactBody(input, ["election"]);
        if (body.election !== manifest.id) fail(400, "election_mismatch");
        if (this.phase() === "open") {
          const existing = this.entries("ballot.open").at(-1);
          if (existing !== undefined) {
            return { index: existing.idx, receipt: parseJson<Receipt>(existing.receipt) };
          }
        }
        if (
          this.phase() !== "setup" ||
          this.countKind("ballot.trustee-commit") !== manifest.trustees.n ||
          this.countKind("ballot.trustee-shares") !== manifest.trustees.n ||
          this.countCredentials() !== manifest.voters ||
          this.countKind("ballot.credentials") === 0
        ) {
          fail(409, "state_conflict");
        }
        const chunkCount = this.countKind("ballot.credentials");
        const firstChunk = this.ctx.storage.sql
          .exec<EntryRow>(
            "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries WHERE kind = 'ballot.credentials' ORDER BY idx LIMIT 1"
          )
          .toArray()[0];
        const expectedChunks =
          firstChunk === undefined ? 0 : parseJson<{ of: number }>(firstChunk.body).of;
        if (chunkCount !== expectedChunks) fail(409, "credentials_incomplete");
        const timestamp = this.now();
        if (timestamp < manifest.opens) fail(409, "election_not_open");
        return this.appendEvent(
          this.origin(),
          "ballot.open",
          { election: manifest.id },
          { timestamp, completePhase: "open", throwAfterPublish, throwBeforePublish },
          () => this.setMeta("phase", "opening")
        );
      })
    );
  }

  cast(
    input: unknown,
    rawBody: Uint8Array,
    ip: string,
    throwAfterPublish = false,
    throwBeforePublish = false
  ): Promise<RoomResult<CastResponse>> {
    const operation = this.processCast(input, rawBody, ip, throwAfterPublish, throwBeforePublish);
    this.inFlightCasts.add(operation);
    return operation
      .then(
        (value) => resultOf(value),
        (error: unknown) => failedResult<CastResponse>(error)
      )
      .finally(() => this.inFlightCasts.delete(operation));
  }

  close(
    token: string | null,
    input: unknown,
    throwAfterPublish = false,
    throwBeforePublish = false
  ): Promise<RoomResult<EntryResponse>> {
    return this.execute(() =>
      this.withTransition(async () => {
        await this.reconcilePending({ onlyKind: "ballot.open" });
        const manifest = this.manifest();
        this.authorize(token, "organizer");
        if (!isRecord(input)) fail(400, "invalid_body");
        const keys = Object.keys(input).sort().join(",");
        if (keys !== "election" && keys !== "election,force") fail(400, "invalid_body");
        if (input.election !== manifest.id) fail(400, "election_mismatch");
        if (input.force !== undefined && typeof input.force !== "boolean") {
          fail(400, "invalid_body");
        }
        const phase = this.phase();
        if (phase === "closed") {
          await this.reconcilePending();
          const existing = this.entries("ballot.close").at(-1);
          if (existing !== undefined) {
            return { index: existing.idx, receipt: parseJson<Receipt>(existing.receipt) };
          }
        }
        if (phase !== "open" && phase !== "closing") fail(409, "state_conflict");
        const timestamp =
          phase === "closing" ? Number(this.metaValue("closing_timestamp")) : this.now();
        if (!Number.isSafeInteger(timestamp) || timestamp < 0) fail(500, "invalid_close_time");
        if (phase !== "closing") {
          const force = input.force === true;
          if (!force && timestamp < manifest.closes) fail(409, "election_not_closed");
          if (force && timestamp < manifest.opens) fail(409, "election_not_open");
        }
        this.closingInProgress = true;
        try {
          this.ctx.storage.transactionSync(() => {
            this.setMeta("phase", "closing");
            this.setMeta("closing_timestamp", String(timestamp));
          });
          await this.waitForCasts();
          await this.reconcilePending({ includeClose: false, throwBeforePublish });
          if (this.hasPendingNonClose()) fail(503, "log_unavailable");
          const pendingClose = this.pendingByKind("ballot.close");
          if (pendingClose !== undefined) {
            return await this.withPendingQueue(() =>
              this.publishPending(
                this.origin(),
                pendingClose,
                throwAfterPublish,
                throwBeforePublish
              )
            );
          }
          return await this.appendEvent(
            this.origin(),
            "ballot.close",
            { election: manifest.id },
            {
              timestamp,
              completePhase: "closed",
              throwAfterPublish,
              throwBeforePublish,
              beforePublish: this.waitForCasts.bind(this)
            },
            () => {
              this.setMeta("phase", "closing");
              this.setMeta("closing_timestamp", String(timestamp));
            }
          );
        } finally {
          this.closingInProgress = false;
        }
      }, false)
    );
  }

  partialDecrypt(token: string | null, input: unknown): Promise<RoomResult<EntryResponse>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        const trusteeIndex = this.authorize(token, "trustee");
        if (this.phase() === "complete") fail(409, "result_exists");
        if (this.phase() !== "closed") fail(409, "state_conflict");
        const partialCount = this.countKind("ballot.partial-decrypt");
        if (partialCount >= manifest.trustees.k) {
          await this.appendResultIfReady();
          fail(409, "result_exists");
        }
        if (this.findIndexed("ballot.partial-decrypt", trusteeIndex) !== undefined) {
          fail(409, "duplicate_partial");
        }
        const body = verifyPartialShape(input, manifest, trusteeIndex);
        const commits = this.trusteeCommits();
        const key = jointElectionKey(commits);
        const digest = manifestHash(manifest);
        const aggregate = this.aggregateLastBallots(manifest);
        const verificationKey = trusteeVerificationKey(commits, trusteeIndex);
        let cursor = 0;
        for (const question of manifest.questions) {
          for (const option of question.options) {
            const item = aggregate.values.get(question.id)?.get(option.id);
            const partial = body.decryptions[cursor];
            if (
              item === undefined ||
              partial === undefined ||
              verifyPartialDecryption(
                digest,
                key,
                trusteeIndex,
                verificationKey,
                question.id,
                option.id,
                item.A,
                partial
              ) === null
            ) {
              fail(422, "invalid_partial");
            }
            cursor += 1;
          }
        }
        const response = await this.appendEvent(this.origin(), "ballot.partial-decrypt", input);
        if (this.countKind("ballot.partial-decrypt") >= manifest.trustees.k) {
          await this.appendResultIfReady();
        }
        return response;
      })
    );
  }

  election(throwBeforePublish = false): Promise<RoomResult<ElectionSummary>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        try {
          await this.reconcilePending({ throwBeforePublish });
        } catch (error) {
          if (!isLogUnavailable(error) || !this.hasPendingKind("ballot.manifest")) throw error;
        }
        const logPending = this.hasPendingKind("ballot.manifest");
        const origin = this.origin();
        const checkpoint = logPending ? null : (await this.latestLog()).receipt.checkpoint;
        return {
          manifest,
          status: this.phase(),
          counts: this.counts(),
          checkpoint,
          origin,
          verifierKey: await this.env.PROOF.verifierKey(origin),
          logPending
        };
      }, false)
    );
  }

  board(from: number, limit: number): Promise<RoomResult<BoardEntry[]>> {
    return this.execute(() =>
      this.withTransition(async () => {
        this.manifest();
        if (!integer(from) || !integer(limit, 1) || limit > 200) fail(400, "invalid_pagination");
        await this.waitForCasts();
        return this.ctx.storage.sql
          .exec<EntryRow>(
            "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries WHERE idx >= ? ORDER BY idx LIMIT ?",
            from,
            limit
          )
          .toArray()
          .map((row) => ({
            index: row.idx,
            kind: row.kind,
            t: decodeEntry(asBytes(row.entry)).t,
            body: parseJson(row.body)
          }));
      })
    );
  }

  exportBundle(): Promise<RoomResult<ReadableStream<Uint8Array>>> {
    return this.execute(() =>
      this.withTransition(async () => {
        this.manifest();
        const { receipt, count } = await this.latestLog();
        const prefix = textEncoder.encode(
          `{"v":1,"origin":${JSON.stringify(this.origin())},"checkpoint":${JSON.stringify(receipt.checkpoint)},"entries":[`
        );
        const pages = this.entryPages(undefined, count);
        let first = true;
        let started = false;
        return new ReadableStream<Uint8Array>({
          pull(controller) {
            if (!started) {
              controller.enqueue(prefix);
              started = true;
              return;
            }
            const next = pages.next();
            if (next.done) {
              controller.enqueue(textEncoder.encode("]}"));
              controller.close();
              return;
            }
            for (const row of next.value) {
              const item = {
                index: row.idx,
                entry: encodeBase64(asBytes(row.entry)),
                body: parseJson(row.body)
              };
              controller.enqueue(textEncoder.encode(`${first ? "" : ","}${JSON.stringify(item)}`));
              first = false;
            }
          }
        });
      })
    );
  }

  ballot(tracker: string): Promise<RoomResult<{ index: number; receipt: Receipt }>> {
    return this.execute(() =>
      this.withTransition(async () => {
        this.manifest();
        const row = this.ctx.storage.sql
          .exec<EntryRow>(
            "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries WHERE kind = 'ballot.cast' AND tracker = ?",
            tracker
          )
          .toArray()[0];
        if (row === undefined) fail(404, "not_found");
        return { index: row.idx, receipt: parseJson<Receipt>(row.receipt) };
      })
    );
  }

  entryReceipt(index: number): Promise<RoomResult<{ index: number; receipt: Receipt }>> {
    return this.execute(() =>
      this.withTransition(async () => {
        this.manifest();
        if (!Number.isSafeInteger(index) || index < 0) fail(400, "invalid_index");
        const { count } = await this.latestLog();
        if (index >= count) fail(404, "not_found");
        const receipt = await this.env.PROOF.receipt(this.origin(), index);
        return { index, receipt };
      })
    );
  }

  lastTracker(credential: string): Promise<RoomResult<{ lastTracker: string }>> {
    return this.execute(() =>
      this.withTransition(async () => {
        this.manifest();
        if (!CREDENTIAL_PATTERN.test(credential)) fail(404, "not_found");
        const row = this.ctx.storage.sql
          .exec<LastCastRow>(
            "SELECT idx, tracker, body, raw_digest, receipt FROM entries WHERE kind = 'ballot.cast' AND credential = ? ORDER BY idx DESC LIMIT 1",
            credential
          )
          .toArray()[0];
        return {
          lastTracker: row === undefined ? "" : ballotTrackerDigest(parseJson<Ballot>(row.body))
        };
      })
    );
  }

  aggregates(): Promise<RoomResult<AggregateItem[]>> {
    return this.execute(() =>
      this.withTransition(async () => {
        const manifest = this.manifest();
        if (this.phase() !== "closed" && this.phase() !== "complete") {
          fail(409, "state_conflict");
        }
        const aggregate = this.aggregateLastBallots(manifest);
        const items: AggregateItem[] = [];
        for (const question of manifest.questions) {
          for (const option of question.options) {
            const value = aggregate.values.get(question.id)?.get(option.id);
            if (value === undefined) fail(500, "internal_error");
            items.push({
              q: question.id,
              o: option.id,
              A: encodeElementHex(value.A),
              B: encodeElementHex(value.B)
            });
          }
        }
        return items;
      })
    );
  }

  private execute<T>(operation: () => T | Promise<T>): Promise<RoomResult<T>> {
    return Promise.resolve()
      .then(operation)
      .then(
        (value) => resultOf(value),
        (error: unknown) => failedResult<T>(error)
      );
  }

  private withTransition<T>(operation: () => Promise<T>, reconcilePending = true): Promise<T> {
    const run = async (): Promise<T> => {
      if (reconcilePending) await this.reconcilePending();
      return operation();
    };
    const next = this.transitionQueue.then(run, run);
    this.transitionQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private withCredentialLock<T>(credential: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.credentialQueues.get(credential) ?? Promise.resolve();
    const next = previous.then(operation, operation);
    this.credentialQueues.set(credential, next);
    void next.then(
      () => {
        if (this.credentialQueues.get(credential) === next)
          this.credentialQueues.delete(credential);
      },
      () => {
        if (this.credentialQueues.get(credential) === next)
          this.credentialQueues.delete(credential);
      }
    );
    return next;
  }

  private async processCast(
    input: unknown,
    rawBody: Uint8Array,
    ip: string,
    throwAfterPublish: boolean,
    throwBeforePublish: boolean
  ): Promise<CastResponse> {
    const timestamp = this.now();
    this.enforceIpRateLimit(ip, timestamp);
    if (!isRecord(input) || typeof input.credential !== "string") fail(422, "invalid_ballot");
    const credential = input.credential;
    if (!CREDENTIAL_PATTERN.test(credential)) fail(422, "invalid_ballot");
    if (!this.hasCredential(credential)) fail(422, "unknown_credential");
    if (this.phase() === "closing") {
      if (!this.closingInProgress) await this.reconcilePending();
      fail(409, "state_conflict");
    }
    return this.withCredentialLock(credential, async () => {
      await this.reconcilePending();
      const manifest = this.manifest();
      if (this.phase() !== "open") fail(409, "state_conflict");
      if (timestamp < manifest.opens || timestamp >= manifest.closes) {
        fail(409, "outside_voting_window");
      }
      let tracker: string;
      try {
        tracker = ballotTracker(input as unknown as Ballot);
      } catch {
        fail(422, "invalid_ballot");
      }
      const latest = this.latestCast(credential);
      const prior = this.findTracker(tracker);
      const expectedPrev =
        latest === undefined ? "" : ballotTrackerDigest(parseJson<Ballot>(latest.body));
      if (prior !== undefined) {
        if (latest?.idx === prior.idx) {
          if (equalBytes(sha256(rawBody), asBytes(prior.raw_digest))) {
            return {
              index: prior.idx,
              tracker,
              receipt: parseJson<Receipt>(prior.receipt),
              checkpoint: parseJson<Receipt>(prior.receipt).checkpoint
            };
          }
          fail(409, "duplicate");
        }
        fail(409, "stale_prev");
      }
      if (input.prev !== expectedPrev) fail(409, "stale_prev");
      this.enforceCredentialRateLimit(credential, timestamp);
      const commits = this.trusteeCommits();
      if (
        !verifyBallot(manifest, jointElectionKey(commits), input, new Set(this.credentialKeys()))
      ) {
        fail(422, "invalid_ballot");
      }
      const response = await this.appendEvent(
        this.origin(),
        "ballot.cast",
        input,
        {
          timestamp,
          credential,
          tracker,
          rawDigest: sha256(rawBody),
          throwAfterPublish,
          throwBeforePublish
        },
        () => {
          const current = this.latestCast(credential);
          const currentPrev =
            current === undefined ? "" : ballotTrackerDigest(parseJson<Ballot>(current.body));
          if (this.findTracker(tracker) !== undefined || input.prev !== currentPrev) {
            fail(409, "stale_prev");
          }
          this.enforceCredentialRateLimit(credential, timestamp);
          this.recordCredentialCast(credential, timestamp);
        }
      );
      return { ...response, tracker, checkpoint: response.receipt.checkpoint };
    });
  }

  private async appendResultIfReady(): Promise<void> {
    const manifest = this.manifest();
    if (this.countKind("ballot.partial-decrypt") < manifest.trustees.k) return;
    const aggregate = this.aggregateLastBallots(manifest);
    const selected = this.entries("ballot.partial-decrypt")
      .map((row) => ({ row, body: parseJson<PartialDecryptionBody>(row.body) }))
      .sort((left, right) => left.body.index - right.body.index)
      .slice(0, manifest.trustees.k);
    const trustees = selected.map(({ body }) => body.index);
    const partials = new Map<
      string,
      Map<string, Map<number, ReturnType<typeof decodeElementHex>>>
    >();
    for (const question of manifest.questions) {
      const row = new Map<string, Map<number, ReturnType<typeof decodeElementHex>>>();
      for (const option of question.options) row.set(option.id, new Map());
      partials.set(question.id, row);
    }
    for (const { body } of selected) {
      for (const item of body.decryptions) {
        partials.get(item.q)?.get(item.o)?.set(body.index, decodeElementHex(item.D));
      }
    }
    const totals = new Map<string, Map<string, number>>();
    for (const question of manifest.questions) {
      const row = new Map<string, number>();
      const aggregateQuestion = aggregate.values.get(question.id);
      const partialQuestion = partials.get(question.id);
      if (aggregateQuestion === undefined || partialQuestion === undefined) {
        fail(500, "tally_failed");
      }
      for (const option of question.options) {
        const item = aggregateQuestion.get(option.id);
        const optionPartials = partialQuestion.get(option.id);
        if (item === undefined || optionPartials === undefined) fail(500, "tally_failed");
        const recovered = recoverOptionTally(item.B, optionPartials, trustees, aggregate.counted);
        if (recovered === null) fail(500, "tally_failed");
        row.set(option.id, recovered);
      }
      totals.set(question.id, row);
    }
    const result = {
      counted: aggregate.counted,
      totals: Object.fromEntries(
        [...totals].map(([questionId, row]) => [questionId, Object.fromEntries(row)])
      ),
      trustees
    };
    if (verifyResultTotals(aggregate, manifest, partials, result) === null) {
      fail(500, "tally_failed");
    }
    await this.appendEvent(this.origin(), "ballot.result", result, { completePhase: "complete" });
  }

  private async appendEvent(
    origin: string,
    kind: string,
    body: unknown,
    options: {
      timestamp?: number;
      credential?: string;
      tracker?: string;
      rawDigest?: Uint8Array;
      completePhase?: string;
      throwAfterPublish?: boolean;
      throwBeforePublish?: boolean;
      beforePublish?: () => Promise<void>;
    } = {},
    onPrepare?: () => void
  ): Promise<EntryResponse> {
    const bodyBytes = jcsBytes(body);
    if (bodyBytes.length >= MAX_BODY_BYTES) fail(413, "body_too_large");
    const timestamp = options.timestamp ?? this.now();
    const commitment = encodeHex(sha256(bodyBytes));
    const entryBytes = encodeEntry({ v: 1, kind, t: timestamp, c: commitment });
    if (entryBytes.length >= MAX_BODY_BYTES) fail(413, "body_too_large");
    const pending = await this.withPendingQueue(async () => {
      const id = this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(
          `INSERT INTO pending (kind, entry, body, credential, tracker, raw_digest, complete_phase)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          kind,
          entryBytes,
          jcs(body),
          options.credential ?? null,
          options.tracker ?? null,
          options.rawDigest ?? null,
          options.completePhase ?? null
        );
        const id =
          this.ctx.storage.sql
            .exec<{ [key: string]: SqlValue; id: number }>("SELECT last_insert_rowid() AS id")
            .toArray()[0]?.id ?? fail(500, "internal_error");
        onPrepare?.();
        return id;
      });
      const pending = this.pendingById(id);
      if (pending === undefined) fail(500, "internal_error");
      return pending;
    });
    await options.beforePublish?.();
    return this.withPendingQueue(() =>
      this.publishPending(
        origin,
        pending,
        options.throwAfterPublish === true,
        options.throwBeforePublish === true
      )
    );
  }

  private withPendingQueue<T>(operation: () => Promise<T>): Promise<T> {
    const next = this.pendingQueue.then(operation, operation);
    this.pendingQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private reconcilePending(
    options: { includeClose?: boolean; onlyKind?: string; throwBeforePublish?: boolean } = {}
  ): Promise<void> {
    return this.withPendingQueue(() => this.reconcilePendingRows(options));
  }

  private async reconcilePendingRows(
    options: { includeClose?: boolean; onlyKind?: string; throwBeforePublish?: boolean } = {}
  ): Promise<void> {
    const rows =
      options.onlyKind === undefined
        ? this.ctx.storage.sql
            .exec<PendingRow>(
              "SELECT id, kind, entry, body, credential, tracker, raw_digest, complete_phase FROM pending ORDER BY CASE WHEN kind = 'ballot.close' THEN 1 ELSE 0 END, id"
            )
            .toArray()
        : this.ctx.storage.sql
            .exec<PendingRow>(
              "SELECT id, kind, entry, body, credential, tracker, raw_digest, complete_phase FROM pending WHERE kind = ? ORDER BY id",
              options.onlyKind
            )
            .toArray();
    for (const row of rows) {
      if (
        row.kind === "ballot.close" &&
        (this.closingInProgress || options.includeClose === false)
      ) {
        continue;
      }
      if (row.kind === "ballot.cast" && this.countKind("ballot.close") > 0) {
        this.ctx.storage.sql.exec("DELETE FROM pending WHERE id = ?", row.id);
        console.error("Discarded pending ballot.cast after ballot.close", {
          id: row.id,
          origin: this.origin()
        });
        continue;
      }
      await this.publishPending(this.origin(), row, false, options.throwBeforePublish === true);
    }
  }

  private pendingById(id: number): PendingRow | undefined {
    return this.ctx.storage.sql
      .exec<PendingRow>(
        "SELECT id, kind, entry, body, credential, tracker, raw_digest, complete_phase FROM pending WHERE id = ?",
        id
      )
      .toArray()[0];
  }

  private hasPendingKind(kind: string): boolean {
    return (
      (this.ctx.storage.sql
        .exec<CountRow>("SELECT COUNT(*) AS count FROM pending WHERE kind = ?", kind)
        .toArray()[0]?.count ?? 0) > 0
    );
  }

  private pendingByKind(kind: string): PendingRow | undefined {
    return this.ctx.storage.sql
      .exec<PendingRow>(
        "SELECT id, kind, entry, body, credential, tracker, raw_digest, complete_phase FROM pending WHERE kind = ? ORDER BY id LIMIT 1",
        kind
      )
      .toArray()[0];
  }

  private hasPendingNonClose(): boolean {
    return (
      (this.ctx.storage.sql
        .exec<CountRow>("SELECT COUNT(*) AS count FROM pending WHERE kind <> 'ballot.close'")
        .toArray()[0]?.count ?? 0) > 0
    );
  }

  private async publishPending(
    origin: string,
    pending: PendingRow,
    throwAfterPublish: boolean,
    throwBeforePublish: boolean
  ): Promise<EntryResponse> {
    const entry = asBytes(pending.entry);
    try {
      if (throwBeforePublish && this.env.ENVIRONMENT === "test") {
        throw new Error("Injected pre-publish failure");
      }
      const [receipt] = await this.env.PROOF.append(origin, [entry]);
      if (receipt === undefined) throw new Error("Proof Core returned no receipt");
      if (throwAfterPublish && this.env.ENVIRONMENT === "test") {
        throw new Error("Injected publish-then-throw failure");
      }
      if (
        receipt.origin !== origin ||
        receipt.index < 0 ||
        !equalBytes(decodeBase64(receipt.entry), entry)
      ) {
        throw new Error("Proof Core returned an invalid receipt");
      }
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(
          `INSERT OR IGNORE INTO entries (idx, kind, entry, body, receipt, credential, tracker, raw_digest)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          receipt.index,
          pending.kind,
          entry,
          pending.body,
          JSON.stringify(receipt),
          pending.credential,
          pending.tracker,
          pending.raw_digest
        );
        this.ctx.storage.sql.exec("DELETE FROM pending WHERE id = ?", pending.id);
        if (pending.complete_phase !== null) this.setMeta("phase", pending.complete_phase);
      });
      return { index: receipt.index, receipt };
    } catch (error) {
      fail(
        503,
        error instanceof Error && error.message === "storage_quota_reached"
          ? "storage_quota_reached"
          : "log_unavailable"
      );
    }
  }

  private validateTokenDigests(tokens: TokenDigest[], trustees: number): void {
    if (!Array.isArray(tokens) || tokens.length !== trustees + 2) fail(400, "invalid_tokens");
    const seen = new Set<string>();
    for (const token of tokens) {
      if (
        !isRecord(token) ||
        !["organizer", "trustee", "credential"].includes(token.role) ||
        !integer(token.index) ||
        typeof token.digest !== "string" ||
        !CREDENTIAL_PATTERN.test(token.digest)
      ) {
        fail(400, "invalid_tokens");
      }
      const key = `${token.role}:${token.index}`;
      if (seen.has(key)) fail(400, "invalid_tokens");
      seen.add(key);
    }
    if (
      !seen.has("organizer:0") ||
      !seen.has("credential:0") ||
      Array.from({ length: trustees }, (_, index) => seen.has(`trustee:${index + 1}`)).some(
        (present) => !present
      )
    ) {
      fail(400, "invalid_tokens");
    }
  }

  private authorize(token: string | null, role: TokenRole): number {
    const normalized = token !== null && TOKEN_PATTERN.test(token) ? token : "";
    const digest = sha256(textEncoder.encode(normalized));
    const rows = this.ctx.storage.sql
      .exec<TokenRow>("SELECT role, idx, digest FROM tokens ORDER BY role, idx")
      .toArray();
    let authorizedIndex: number | undefined;
    for (const row of rows) {
      const matches = equalBytes(digest, asBytes(row.digest));
      if (matches && row.role === role) authorizedIndex = row.idx;
    }
    if (authorizedIndex === undefined) fail(401, "unauthorized");
    return authorizedIndex;
  }

  private enforceIpRateLimit(ip: string, timestamp: number): void {
    const ipKey = encodeHex(sha256(textEncoder.encode(ip || "unknown")));
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM rate_events WHERE created_at < ?", timestamp - 59);
      const ipCount =
        this.ctx.storage.sql
          .exec<CountRow>(
            "SELECT COUNT(*) AS count FROM rate_events WHERE scope = 'ip' AND key = ? AND created_at >= ?",
            ipKey,
            timestamp - 59
          )
          .toArray()[0]?.count ?? 0;
      if (ipCount >= 120) fail(429, "rate_limited");
      this.ctx.storage.sql.exec(
        "INSERT INTO rate_events (scope, key, created_at) VALUES ('ip', ?, ?)",
        ipKey,
        timestamp
      );
    });
  }

  private enforceCredentialRateLimit(credential: string, timestamp: number): void {
    const credentialCount =
      this.ctx.storage.sql
        .exec<CountRow>(
          "SELECT COUNT(*) AS count FROM rate_events WHERE scope = 'credential' AND key = ? AND created_at >= ?",
          credential,
          timestamp - 59
        )
        .toArray()[0]?.count ?? 0;
    if (credentialCount >= 30) fail(429, "rate_limited");
  }

  private recordCredentialCast(credential: string, timestamp: number): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO rate_events (scope, key, created_at) VALUES ('credential', ?, ?)",
      credential,
      timestamp
    );
  }

  private async waitForCasts(): Promise<void> {
    while (this.inFlightCasts.size > 0) {
      await Promise.allSettled([...this.inFlightCasts]);
    }
  }

  private async latestLog(): Promise<{ receipt: Receipt; count: number }> {
    while (true) {
      await this.waitForCasts();
      const last = this.lastEntry();
      if (last === undefined) fail(500, "internal_error");
      const receipt = await this.env.PROOF.receipt(this.origin(), last.idx);
      const size = parseCheckpoint(receipt.checkpoint).size;
      const count = this.countEntries();
      if (size === BigInt(count) && last.idx === count - 1) {
        return { receipt, count };
      }
      if (size < BigInt(count)) fail(500, "log_size_mismatch");
      await this.waitForCasts();
      if (this.countEntries() === count) fail(500, "log_size_mismatch");
    }
  }

  private manifest(): BallotManifest {
    const value = this.metaValue("manifest");
    if (value === undefined) fail(404, "not_found");
    return parseJson<BallotManifest>(value);
  }

  private phase(): string {
    return this.metaValue("phase") ?? "setup";
  }

  private origin(): string {
    const value = this.metaValue("origin");
    if (value === undefined) fail(404, "not_found");
    return value;
  }

  private now(): number {
    if (this.env.ENVIRONMENT === "test" && this.env.TEST_NOW !== undefined) {
      const value = Number(this.env.TEST_NOW);
      if (Number.isSafeInteger(value) && value >= 0) return value;
      fail(500, "invalid_test_clock");
    }
    return Math.floor(Date.now() / 1000);
  }

  private credentialChunkLimit(): number {
    if (this.env.ENVIRONMENT !== "test" || this.env.TEST_CREDENTIAL_CHUNK_LIMIT === undefined) {
      return MAX_CREDENTIAL_CHUNK;
    }
    const limit = Number(this.env.TEST_CREDENTIAL_CHUNK_LIMIT);
    return Number.isSafeInteger(limit) && limit > 0
      ? Math.min(limit, MAX_CREDENTIAL_CHUNK)
      : MAX_CREDENTIAL_CHUNK;
  }

  private metaValue(key: string): string | undefined {
    return this.ctx.storage.sql
      .exec<MetaRow>("SELECT value FROM meta WHERE key = ?", key)
      .toArray()[0]?.value;
  }

  private setMeta(key: string, value: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      value
    );
  }

  private countKind(kind: string): number {
    return (
      this.ctx.storage.sql
        .exec<CountRow>("SELECT COUNT(*) AS count FROM entries WHERE kind = ?", kind)
        .toArray()[0]?.count ?? 0
    );
  }

  private countCredentials(): number {
    return (
      this.ctx.storage.sql.exec<CountRow>("SELECT COUNT(*) AS count FROM credentials").toArray()[0]
        ?.count ?? 0
    );
  }

  private counts(): RoomCounts {
    return {
      trusteeCommits: this.countKind("ballot.trustee-commit"),
      trusteeShares: this.countKind("ballot.trustee-shares"),
      credentialChunks: this.countKind("ballot.credentials"),
      credentials: this.countCredentials(),
      casts: this.countKind("ballot.cast"),
      partialDecryptions: this.countKind("ballot.partial-decrypt")
    };
  }

  private pageSize(): number {
    if (this.env.ENVIRONMENT !== "test" || this.env.TEST_PAGE_SIZE === undefined) {
      return ENTRY_PAGE_SIZE;
    }
    const size = Number(this.env.TEST_PAGE_SIZE);
    return Number.isSafeInteger(size) && size > 0
      ? Math.min(size, ENTRY_PAGE_SIZE)
      : ENTRY_PAGE_SIZE;
  }

  private *entryPages(
    kind?: string,
    endExclusive = Number.MAX_SAFE_INTEGER
  ): Generator<EntryRow[]> {
    let cursor = -1;
    while (true) {
      const rows =
        kind === undefined
          ? this.ctx.storage.sql
              .exec<EntryRow>(
                "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries WHERE idx > ? AND idx < ? ORDER BY idx LIMIT ?",
                cursor,
                endExclusive,
                this.pageSize()
              )
              .toArray()
          : this.ctx.storage.sql
              .exec<EntryRow>(
                "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries WHERE kind = ? AND idx > ? AND idx < ? ORDER BY idx LIMIT ?",
                kind,
                cursor,
                endExclusive,
                this.pageSize()
              )
              .toArray();
      if (rows.length === 0) return;
      yield rows;
      cursor = rows.at(-1)?.idx ?? cursor;
    }
  }

  private entries(kind?: string): EntryRow[] {
    return Array.from(this.entryPages(kind)).flat();
  }

  private countEntries(): number {
    return (
      this.ctx.storage.sql.exec<CountRow>("SELECT COUNT(*) AS count FROM entries").toArray()[0]
        ?.count ?? 0
    );
  }

  private lastEntry(): EntryRow | undefined {
    return this.ctx.storage.sql
      .exec<EntryRow>(
        "SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest FROM entries ORDER BY idx DESC LIMIT 1"
      )
      .toArray()[0];
  }

  private findCommit(index: number): EntryRow | undefined {
    return this.entries("ballot.trustee-commit").find(
      (row) => parseJson<{ index: number }>(row.body).index === index
    );
  }

  private findIndexed(kind: string, index: number): EntryRow | undefined {
    return this.entries(kind).find((row) => parseJson<{ index: number }>(row.body).index === index);
  }

  private credentialKeys(): string[] {
    return this.ctx.storage.sql
      .exec<{ [key: string]: SqlValue; key: string }>("SELECT key FROM credentials ORDER BY seq")
      .toArray()
      .map((row) => row.key);
  }

  private lastCredentialKey(): string | undefined {
    return this.ctx.storage.sql
      .exec<{ [key: string]: SqlValue; key: string }>(
        "SELECT key FROM credentials ORDER BY seq DESC LIMIT 1"
      )
      .toArray()[0]?.key;
  }

  private hasCredential(key: string): boolean {
    return (
      this.ctx.storage.sql
        .exec<{ [key: string]: SqlValue; key: string }>(
          "SELECT key FROM credentials WHERE key = ? LIMIT 1",
          key
        )
        .toArray().length > 0
    );
  }

  private trusteeCommits(): TrusteeCommit[] {
    return this.entries("ballot.trustee-commit")
      .map((row) => parseJson<TrusteeCommit>(row.body))
      .sort((left, right) => left.index - right.index);
  }

  private aggregateLastBallots(manifest: BallotManifest) {
    const accumulator = createAggregateAccumulator(manifest);
    let cursor = -1;
    while (true) {
      const rows = this.ctx.storage.sql
        .exec<EntryRow>(
          `SELECT idx, kind, entry, body, receipt, credential, tracker, raw_digest
           FROM entries
           WHERE kind = 'ballot.cast'
             AND idx IN (
               SELECT MAX(idx) FROM entries WHERE kind = 'ballot.cast' GROUP BY credential
             )
             AND idx > ?
           ORDER BY idx LIMIT ?`,
          cursor,
          this.pageSize()
        )
        .toArray();
      if (rows.length === 0) return accumulator.finish();
      for (const row of rows) accumulator.add(parseJson<Ballot>(row.body));
      cursor = rows.at(-1)?.idx ?? cursor;
    }
  }

  private latestCast(credential: string): LastCastRow | undefined {
    return this.ctx.storage.sql
      .exec<LastCastRow>(
        "SELECT idx, tracker, body, raw_digest, receipt FROM entries WHERE kind = 'ballot.cast' AND credential = ? ORDER BY idx DESC LIMIT 1",
        credential
      )
      .toArray()[0];
  }

  private findTracker(tracker: string): TrackerRow | undefined {
    return this.ctx.storage.sql
      .exec<TrackerRow>(
        "SELECT idx, credential, raw_digest, receipt FROM entries WHERE kind = 'ballot.cast' AND tracker = ? LIMIT 1",
        tracker
      )
      .toArray()[0];
  }
}
