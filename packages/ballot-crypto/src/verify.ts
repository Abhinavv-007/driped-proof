import {
  decodeBase64,
  decodeEntry,
  encodeHex,
  parseCheckpoint,
  rootFromLeaves,
  verifyCheckpoint
} from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { ballotTrackerDigest, verifyBallot } from "./ballot.js";
import type { Ballot } from "./ballot.js";
import { verifyTrusteeCommit, jointElectionKey, trusteeVerificationKey } from "./dkg.js";
import type { TrusteeCommit } from "./dkg.js";
import { BallotError } from "./errors.js";
import type { VerifyErrorCode } from "./errors.js";
import { decodeElementHex } from "./group.js";
import { assertSafeJson, canonicalJsonBytes, exactKeys, isRecord } from "./json.js";
import { validateManifest } from "./manifest.js";
import type { BallotManifest } from "./manifest.js";
import { verifyPartialDecryption, verifyResultTotals, aggregateLastBallots } from "./tally.js";
import type { Aggregate, PartialDecryptionBody } from "./tally.js";

export interface ElectionBundleEntry {
  index: number;
  entry: string;
  body: unknown;
}

export interface ElectionBundle {
  v: 1;
  origin: string;
  checkpoint: string;
  entries: ElectionBundleEntry[];
}

export interface VerifyElectionOptions {
  logKey: string;
  witnessKeys?: readonly string[];
  minCosigners?: number;
  now?: number;
}

export interface ElectionVerification {
  ok: boolean;
  errors: VerifyErrorCode[];
  totals: Record<string, Record<string, number>> | null;
}

interface ParsedEntry {
  index: number;
  kind: string;
  t: number;
  c: string;
  bytes: Uint8Array;
  body: unknown;
}

function fail(code: VerifyErrorCode, message: string): never {
  throw new BallotError(code, message);
}

function success(totals: Record<string, Record<string, number>>): ElectionVerification {
  return { ok: true, errors: [], totals };
}

function failure(code: VerifyErrorCode): ElectionVerification {
  return { ok: false, errors: [code], totals: null };
}

function bodyRecord(entry: ParsedEntry, keys: readonly string[]): Record<string, unknown> {
  if (!isRecord(entry.body) || !exactKeys(entry.body, keys)) {
    return fail("ENTRY_INVALID", `${entry.kind} body has missing or unknown fields`);
  }
  return entry.body;
}

function validateShareBody(entry: ParsedEntry, n: number): void {
  const body = bodyRecord(entry, ["index", "shares"]);
  const index = body.index;
  if (!Number.isSafeInteger(index) || (index as number) < 1 || (index as number) > n) {
    fail("CEREMONY_INVALID", "Invalid trustee share index");
  }
  if (!Array.isArray(body.shares) || body.shares.length !== n - 1) {
    fail("CEREMONY_INVALID", "Trustee share list has wrong length");
  }
  let previous = 0;
  for (const share of body.shares) {
    if (!isRecord(share) || !exactKeys(share, ["to", "R", "ct"])) {
      fail("CEREMONY_INVALID", "Invalid trustee share shape");
    }
    const to = share.to;
    if (
      !Number.isSafeInteger(to) ||
      (to as number) < 1 ||
      (to as number) > n ||
      to === index ||
      (to as number) <= previous
    ) {
      fail("CEREMONY_INVALID", "Trustee shares must be unique and sorted");
    }
    try {
      decodeElementHex(share.R, true);
      const ciphertext = decodeBase64(share.ct as string);
      if (ciphertext.length !== 48) fail("CEREMONY_INVALID", "Invalid share ciphertext length");
    } catch {
      fail("CEREMONY_INVALID", "Invalid trustee share encoding");
    }
    previous = to as number;
  }
}

function verifyEventOrder(
  entries: readonly ParsedEntry[],
  manifest: BallotManifest,
  mode: "complete" | "closed-prefix"
): {
  commits: TrusteeCommit[];
  credentialKeys: string[];
  ballots: Ballot[];
  partialEvents: Array<{ index: number; body: PartialDecryptionBody }>;
  aggregate: Aggregate;
  result: unknown;
  hasResult: boolean;
} {
  let cursor = 1;
  const take = (kind: string): ParsedEntry => {
    const entry = entries[cursor];
    if (entry === undefined || entry.kind !== kind) fail("EVENT_ORDER", `Expected ${kind}`);
    cursor += 1;
    return entry;
  };

  const commits: TrusteeCommit[] = [];
  const seenCommit = new Set<number>();
  for (let i = 0; i < manifest.trustees.n; i += 1) {
    const entry = take("ballot.trustee-commit");
    if (!verifyTrusteeCommit(manifest, entry.body))
      fail("CEREMONY_INVALID", "Invalid trustee commitment proof");
    const commit = entry.body as TrusteeCommit;
    if (seenCommit.has(commit.index)) fail("CEREMONY_INVALID", "Duplicate trustee commitment");
    seenCommit.add(commit.index);
    commits.push(commit);
  }
  if (seenCommit.size !== manifest.trustees.n)
    fail("CEREMONY_INVALID", "Missing trustee commitment");
  if (jointElectionKey(commits).is0())
    fail("DKG_DEGENERATE_KEY", "Joint election key is the identity");

  const seenShares = new Set<number>();
  for (let i = 0; i < manifest.trustees.n; i += 1) {
    const entry = take("ballot.trustee-shares");
    const body = entry.body as Record<string, unknown>;
    validateShareBody(entry, manifest.trustees.n);
    const index = body.index as number;
    if (seenShares.has(index)) fail("CEREMONY_INVALID", "Duplicate trustee shares");
    seenShares.add(index);
  }

  const credentialKeys: string[] = [];
  let expectedChunk = 0;
  let chunkCount = -1;
  while (entries[cursor]?.kind === "ballot.credentials") {
    const entry = take("ballot.credentials");
    const body = bodyRecord(entry, ["chunk", "of", "keys"]);
    if (
      !Number.isSafeInteger(body.chunk) ||
      !Number.isSafeInteger(body.of) ||
      body.chunk !== expectedChunk ||
      (body.of as number) < 1 ||
      (chunkCount !== -1 && body.of !== chunkCount) ||
      !Array.isArray(body.keys) ||
      body.keys.length < 1 ||
      body.keys.length > 1000
    ) {
      fail("CREDENTIALS_INVALID", "Invalid credential chunk");
    }
    chunkCount = body.of as number;
    if (body.keys.some((key) => typeof key !== "string" || !/^[0-9a-f]{64}$(?![\s\S])/.test(key))) {
      fail("CREDENTIALS_INVALID", "Invalid credential public key");
    }
    credentialKeys.push(...(body.keys as string[]));
    expectedChunk += 1;
  }
  if (chunkCount < 1 || expectedChunk !== chunkCount)
    fail("CREDENTIALS_INVALID", "Missing credential chunks");
  if (credentialKeys.length !== manifest.voters)
    fail("CREDENTIALS_INVALID", "Credential count mismatch");
  for (let index = 1; index < credentialKeys.length; index += 1) {
    if ((credentialKeys[index - 1] ?? "") >= (credentialKeys[index] ?? "")) {
      fail("CREDENTIALS_INVALID", "Credential keys must be globally sorted and unique");
    }
  }

  const open = take("ballot.open");
  const openBody = bodyRecord(open, ["election"]);
  if (openBody.election !== manifest.id) fail("EVENT_ORDER", "Open event election mismatch");
  const ballots: Ballot[] = [];
  const credentialSet = new Set(credentialKeys);
  const lastTrackerByCredential = new Map<string, string>();
  const acceptedTrackers = new Set<string>();
  while (entries[cursor]?.kind === "ballot.cast") {
    const entry = take("ballot.cast");
    if (entry.t < manifest.opens || entry.t >= manifest.closes) {
      fail("EVENT_ORDER", "Cast timestamp is outside election window");
    }
    if (!verifyBallot(manifest, jointElectionKey(commits), entry.body, credentialSet)) {
      fail("BALLOT_INVALID", "Ballot signature or proof is invalid");
    }
    const ballot = entry.body;
    const tracker = ballotTrackerDigest(ballot);
    if (acceptedTrackers.has(tracker)) fail("BALLOT_INVALID", "Ballot tracker is a duplicate");
    if (ballot.prev !== (lastTrackerByCredential.get(ballot.credential) ?? "")) {
      fail("BALLOT_INVALID", "Ballot does not extend the credential tracker chain");
    }
    acceptedTrackers.add(tracker);
    lastTrackerByCredential.set(ballot.credential, tracker);
    ballots.push(ballot);
  }
  const close = take("ballot.close");
  const closeBody = bodyRecord(close, ["election"]);
  if (closeBody.election !== manifest.id) fail("EVENT_ORDER", "Close event election mismatch");

  const aggregate = aggregateLastBallots(manifest, ballots);
  const partialEvents: Array<{ index: number; body: PartialDecryptionBody }> = [];
  const seenPartials = new Set<number>();
  while (entries[cursor]?.kind === "ballot.partial-decrypt") {
    const entry = take("ballot.partial-decrypt");
    const body = entry.body;
    if (
      !isRecord(body) ||
      !exactKeys(body, ["index", "decryptions"]) ||
      !Number.isSafeInteger(body.index) ||
      (body.index as number) < 1 ||
      (body.index as number) > manifest.trustees.n ||
      seenPartials.has(body.index as number)
    ) {
      fail("TALLY_INVALID", "Invalid or duplicate partial-decryption trustee");
    }
    if (
      !Array.isArray(body.decryptions) ||
      body.decryptions.length !== manifest.questions.reduce((sum, q) => sum + q.options.length, 0)
    ) {
      fail("TALLY_INVALID", "Partial-decryption list has wrong length");
    }
    const index = body.index as number;
    const verificationKey = trusteeVerificationKey(commits, index);
    if (verificationKey.is0()) fail("CEREMONY_INVALID", "Trustee verification key is the identity");
    let itemIndex = 0;
    for (const question of manifest.questions) {
      for (const option of question.options) {
        const item = aggregate.values.get(question.id)?.get(option.id);
        if (item === undefined) fail("TALLY_INVALID", "Missing tally aggregate");
        const partial = verifyPartialDecryption(
          sha256(canonicalJsonBytes(manifest)),
          jointElectionKey(commits),
          index,
          verificationKey,
          question.id,
          option.id,
          item.A,
          body.decryptions[itemIndex]
        );
        if (partial === null) fail("TALLY_INVALID", "Invalid partial-decryption proof");
        itemIndex += 1;
      }
    }
    seenPartials.add(index);
    partialEvents.push({ index, body: body as unknown as PartialDecryptionBody });
  }
  if (mode === "complete" && partialEvents.length < manifest.trustees.k)
    fail("TALLY_INVALID", "Not enough trustee decryptions");
  const hasResult = mode === "complete" || entries[cursor]?.kind === "ballot.result";
  let result: unknown = undefined;
  if (hasResult) {
    const resultEntry = take("ballot.result");
    result = resultEntry.body;
    if (mode === "closed-prefix" && partialEvents.length < manifest.trustees.k) {
      fail("TALLY_INVALID", "Not enough trustee decryptions");
    }
  }
  if (cursor !== entries.length) fail("EVENT_ORDER", "Unexpected entries after ballot.result");
  return { commits, credentialKeys, ballots, partialEvents, aggregate, result, hasResult };
}

interface VerifiedElectionBundle {
  manifest: BallotManifest;
  commits: TrusteeCommit[];
  aggregate: Aggregate;
  partialEvents: Array<{ index: number; body: PartialDecryptionBody }>;
  result: unknown;
  hasResult: boolean;
}

export type ClosedElectionPrefixVerification =
  | {
      ok: true;
      manifest: BallotManifest;
      commits: TrusteeCommit[];
      aggregate: Aggregate;
    }
  | { ok: false; errors: VerifyErrorCode[] };

function verifyElectionBundleData(
  input: unknown,
  options: VerifyElectionOptions,
  mode: "complete" | "closed-prefix"
): VerifiedElectionBundle {
  assertSafeJson(input);
  if (
    !isRecord(input) ||
    !exactKeys(input, ["v", "origin", "checkpoint", "entries"]) ||
    input.v !== 1 ||
    typeof input.origin !== "string" ||
    typeof input.checkpoint !== "string" ||
    !Array.isArray(input.entries)
  ) {
    fail("BUNDLE_INVALID", "Invalid election bundle");
  }
  const originMatch = /^proof\.driped\.in\/ballot\/([a-z0-9][a-z0-9-]{7,62})$/.exec(input.origin);
  if (originMatch === null || originMatch[0] !== input.origin) {
    fail("BUNDLE_INVALID", "Invalid ballot origin");
  }
  if (
    typeof options.logKey !== "string" ||
    !Array.isArray(options.witnessKeys ?? []) ||
    !Number.isSafeInteger(options.minCosigners ?? 0) ||
    (options.minCosigners ?? 0) < 0
  ) {
    fail("BUNDLE_INVALID", "Invalid verifier options");
  }
  let checkpoint;
  try {
    checkpoint = parseCheckpoint(input.checkpoint);
  } catch {
    fail("CHECKPOINT_INVALID", "Invalid checkpoint");
  }
  let verified;
  try {
    verified = verifyCheckpoint(
      input.checkpoint,
      [options.logKey],
      options.witnessKeys ?? [],
      options.now === undefined ? {} : { now: options.now }
    );
  } catch {
    fail("CHECKPOINT_UNTRUSTED", "Checkpoint signature did not verify");
  }
  if (verified.cosigners.length < (options.minCosigners ?? 0)) {
    fail("COSIGNER_THRESHOLD", "Cosigner threshold was not met");
  }
  if (checkpoint.origin !== input.origin || originMatch[1] === undefined) {
    fail("CHECKPOINT_ORIGIN", "Checkpoint origin does not match bundle");
  }
  if (input.entries.length !== Number(checkpoint.size)) fail("ENTRY_COUNT", "Entry count mismatch");

  const parsed: ParsedEntry[] = [];
  const exactEntries: Uint8Array[] = [];
  for (let index = 0; index < input.entries.length; index += 1) {
    const item = input.entries[index];
    if (
      !isRecord(item) ||
      !exactKeys(item, ["index", "entry", "body"]) ||
      !Number.isSafeInteger(item.index) ||
      typeof item.entry !== "string"
    ) {
      fail("ENTRY_INVALID", "Invalid entry bundle element");
    }
    if (item.index !== index) fail("ENTRY_INDEX", "Entry index mismatch");
    let bytes: Uint8Array;
    let entry;
    try {
      bytes = decodeBase64(item.entry);
      if (bytes.length >= 65_536) fail("ENTRY_INVALID", "Entry exceeds 64 KiB");
      entry = decodeEntry(bytes);
    } catch {
      fail("ENTRY_INVALID", "Invalid or non-canonical entry");
    }
    let bodyBytes: Uint8Array;
    try {
      bodyBytes = canonicalJsonBytes(item.body);
    } catch {
      fail("BODY_COMMITMENT", "Invalid entry body");
    }
    if (bodyBytes.length >= 65_536) fail("BODY_COMMITMENT", "Entry body exceeds 64 KiB");
    const bodyDigest = encodeHex(sha256(bodyBytes));
    if (bodyDigest !== entry.c) fail("BODY_COMMITMENT", "Entry body commitment mismatch");
    exactEntries.push(bytes);
    parsed.push({ index, kind: entry.kind, t: entry.t, c: entry.c, bytes, body: item.body });
  }
  if (exactEntries.length === 0 || parsed[0]?.kind !== "ballot.manifest") {
    fail("MANIFEST_INVALID", "Entry zero must be ballot.manifest");
  }
  if (!equalBytes(rootFromLeaves(exactEntries), checkpoint.root)) {
    fail("ROOT_MISMATCH", "Election bundle root does not match checkpoint");
  }
  const manifestEntry = parsed[0];
  if (manifestEntry === undefined) fail("MANIFEST_INVALID", "Missing manifest entry");
  try {
    validateManifest(manifestEntry.body);
  } catch {
    fail("MANIFEST_INVALID", "Invalid manifest");
  }
  const manifest = manifestEntry.body as BallotManifest;
  if (manifest.id !== originMatch[1])
    fail("CHECKPOINT_ORIGIN", "Election id does not match origin");
  if (parsed.length !== Number(checkpoint.size)) fail("ENTRY_COUNT", "Entry count mismatch");

  const events = verifyEventOrder(parsed, manifest, mode);
  return {
    manifest,
    commits: events.commits,
    aggregate: events.aggregate,
    partialEvents: events.partialEvents,
    result: events.result,
    hasResult: events.hasResult
  };
}

function verifyElectionBundleTotals(
  bundle: VerifiedElectionBundle
): Record<string, Record<string, number>> | null {
  if (!bundle.hasResult) return null;
  const partialMap = new Map<
    string,
    Map<string, Map<number, ReturnType<typeof decodeElementHex>>>
  >();
  for (const question of bundle.manifest.questions) {
    const row = new Map<string, Map<number, ReturnType<typeof decodeElementHex>>>();
    for (const option of question.options) row.set(option.id, new Map());
    partialMap.set(question.id, row);
  }
  for (const event of bundle.partialEvents) {
    let cursor = 0;
    for (const question of bundle.manifest.questions) {
      for (const option of question.options) {
        const item = event.body.decryptions[cursor];
        const D = decodeElementHex(item?.D);
        partialMap.get(question.id)?.get(option.id)?.set(event.index, D);
        cursor += 1;
      }
    }
  }
  return verifyResultTotals(bundle.aggregate, bundle.manifest, partialMap, bundle.result);
}

function verifyElectionBundleInner(
  input: unknown,
  options: VerifyElectionOptions
): ElectionVerification {
  try {
    const bundle = verifyElectionBundleData(input, options, "complete");
    const totals = verifyElectionBundleTotals(bundle);
    if (totals === null) fail("TALLY_INVALID", "Tally result did not verify");
    return success(totals);
  } catch (error) {
    if (error instanceof BallotError) return failure(error.code);
    return failure("BUNDLE_INVALID");
  }
}

function verifyClosedElectionPrefixInner(
  input: unknown,
  options: VerifyElectionOptions
): ClosedElectionPrefixVerification {
  try {
    const bundle = verifyElectionBundleData(input, options, "closed-prefix");
    if (bundle.hasResult && verifyElectionBundleTotals(bundle) === null) {
      fail("TALLY_INVALID", "Tally result did not verify");
    }
    return {
      ok: true,
      manifest: bundle.manifest,
      commits: bundle.commits,
      aggregate: bundle.aggregate
    };
  } catch (error) {
    return {
      ok: false,
      errors: [error instanceof BallotError ? error.code : "BUNDLE_INVALID"]
    };
  }
}

export function verifyElectionBundle(
  bundle: unknown,
  opts: VerifyElectionOptions
): ElectionVerification {
  return verifyElectionBundleInner(bundle, opts);
}

export function verifyClosedElectionPrefix(
  bundle: unknown,
  opts: VerifyElectionOptions
): ClosedElectionPrefixVerification {
  return verifyClosedElectionPrefixInner(bundle, opts);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let different = 0;
  for (let index = 0; index < left.length; index += 1)
    different |= (left[index] ?? 0) ^ (right[index] ?? 0);
  return different === 0;
}
