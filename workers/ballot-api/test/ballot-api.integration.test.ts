import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  aggregateLastBallots,
  ballotTracker,
  ballotTrackerDigest,
  createBallot,
  createPartialDecryptionBody,
  createTrusteeCommit,
  jointElectionKey,
  manifestHash,
  SCALAR_ORDER,
  trusteeVerificationKey,
  verifyElectionBundle
} from "@driped/ballot-crypto";
import {
  deterministicRandom,
  fixtureManifest,
  makeElectionFixture as makeFixture
} from "../../../packages/ballot-crypto/test/fixture.js";
import { encodeHex } from "@driped/proof";

const ballotRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(ballotRoot, "../..");
const verifierRoot = resolve(repoRoot, "verifier-py");
const python = resolve(process.env.PYTHON_VERIFIER ?? resolve(verifierRoot, ".venv/bin/python"));
const logMasterSeed = "00".repeat(32);
const rootSeed = "11".repeat(32);
const readTokenKey = "22".repeat(32);

interface Tokens {
  organizerToken: string;
  trusteeTokens: string[];
  credentialToken: string;
}

interface ApiResponse<T = unknown> {
  response: Response;
  body: T;
}

let miniflare: Miniflare | undefined;

async function setProofBudget(writesFrozen: boolean): Promise<void> {
  const activeMiniflare = miniflare;
  if (activeMiniflare === undefined) throw new Error("Miniflare is not initialized");
  const registry = await activeMiniflare.getDurableObjectNamespace("REGISTRY", "proof-core");
  const stub = registry.get(registry.idFromName("registry")) as unknown as {
    setR2Budget(state: {
      writesFrozen: boolean;
      readsFrozen: boolean;
      reasons: string[];
      storageBytes: number;
      classA: number;
      classB: number;
      checkedAt: number;
    }): Promise<void>;
  };
  await stub.setR2Budget({
    writesFrozen,
    readsFrozen: false,
    reasons: writesFrozen ? ["class_a_limit"] : [],
    storageBytes: 0,
    classA: writesFrozen ? 900_000 : 0,
    classB: 0,
    checkedAt: Date.now()
  });
}

async function request<T = unknown>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    rawBody?: string;
    token?: string;
    contentType?: string;
    headers?: Record<string, string>;
    origin?: string;
    ip?: string;
  } = {}
): Promise<ApiResponse<T>> {
  const method = options.method ?? "GET";
  const headers = new Headers(options.headers);
  if (options.body !== undefined || options.rawBody !== undefined) {
    headers.set("content-type", options.contentType ?? "application/json");
  }
  if (options.token !== undefined) headers.set("authorization", `Bearer ${options.token}`);
  if (options.origin !== undefined) headers.set("origin", options.origin);
  if (options.ip !== undefined) headers.set("cf-connecting-ip", options.ip);
  const body =
    options.rawBody ?? (options.body === undefined ? undefined : JSON.stringify(options.body));
  if (miniflare === undefined) throw new Error("Miniflare is not initialized");
  const response = await miniflare.dispatchFetch(`https://ballot.test${path}`, {
    method,
    headers,
    ...(body === undefined ? {} : { body })
  });
  const responseBody = (await response.json().catch(() => null)) as T;
  return { response, body: responseBody };
}

async function createElection(fixture: Awaited<ReturnType<typeof makeFixture>>): Promise<Tokens> {
  const result = await request<Tokens>("/v1/elections", {
    method: "POST",
    body: { manifest: fixture.manifest, "cf-turnstile-response": "pass" }
  });
  expect(result.response.status).toBe(201);
  return result.body;
}

async function post<T = unknown>(
  path: string,
  body: unknown,
  token?: string,
  ip = "203.0.113.10"
): Promise<ApiResponse<T>> {
  return request<T>(path, { method: "POST", body, ...(token === undefined ? {} : { token }), ip });
}

async function setUpCeremony(
  fixture: Awaited<ReturnType<typeof makeFixture>>,
  tokens: Tokens,
  credentialChunkSize = 20
): Promise<void> {
  const id = fixture.manifest.id;
  for (const commit of fixture.commits) {
    const token = tokens.trusteeTokens[commit.index - 1];
    if (token === undefined) throw new Error("Missing trustee token");
    const result = await post(`/v1/elections/${id}/trustee-commit`, commit, token);
    expect(result.response.status).toBe(200);
  }
  for (const shares of fixture.shares) {
    const token = tokens.trusteeTokens[shares.index - 1];
    if (token === undefined) throw new Error("Missing trustee token");
    const result = await post(`/v1/elections/${id}/trustee-shares`, shares, token);
    expect(result.response.status).toBe(200);
  }
  const credentials = fixture.credentials.map((credential) => encodeHex(credential.publicKey));
  const chunks = Math.ceil(credentials.length / credentialChunkSize);
  for (let chunk = 0; chunk < chunks; chunk += 1) {
    const keys = credentials.slice(chunk * credentialChunkSize, (chunk + 1) * credentialChunkSize);
    const result = await post(
      `/v1/elections/${id}/credentials`,
      { chunk, of: chunks, keys },
      tokens.credentialToken
    );
    expect(result.response.status).toBe(200);
  }
}

async function openElection(
  fixture: Awaited<ReturnType<typeof makeFixture>>,
  tokens: Tokens
): Promise<void> {
  const result = await post(
    `/v1/elections/${fixture.manifest.id}/open`,
    { election: fixture.manifest.id },
    tokens.organizerToken
  );
  expect(result.response.status).toBe(200);
}

async function closeElection(
  fixture: Awaited<ReturnType<typeof makeFixture>>,
  tokens: Tokens,
  force = true
): Promise<ApiResponse<{ index: number; receipt: unknown }>> {
  return post(
    `/v1/elections/${fixture.manifest.id}/close`,
    { election: fixture.manifest.id, force },
    tokens.organizerToken
  );
}

function rootOptions() {
  return {
    logKey: "",
    now: 150
  };
}

async function verifyBundleInPython(
  bundle: unknown,
  logKey: string,
  expectedTotals: Record<string, Record<string, number>>
): Promise<void> {
  const directory = await mkdtemp(resolve(tmpdir(), "driped-ballot-api-"));
  const bundlePath = resolve(directory, "export.json");
  try {
    await writeFile(bundlePath, JSON.stringify(bundle));
    const result = spawnSync(
      python,
      ["-m", "driped_verify", "ballot", bundlePath, "--log-key", logKey],
      { cwd: verifierRoot, encoding: "utf8" }
    );
    if (result.error !== undefined) throw result.error;
    expect(result.status, result.stderr || result.stdout).toBe(0);
    const output = JSON.parse(result.stdout) as {
      ok: boolean;
      errors: string[];
      totals: Record<string, Record<string, number>>;
    };
    expect(output).toEqual({ ok: true, errors: [], totals: expectedTotals });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function createElectionVerifier(
  bundle: Parameters<typeof verifyElectionBundle>[0],
  logKey: string
) {
  return verifyElectionBundle(bundle, { ...rootOptions(), logKey });
}

async function finishElectionAndVerify(
  fixture: Awaited<ReturnType<typeof makeFixture>>,
  tokens: Tokens,
  options: {
    firstCommitAlreadyPublished?: boolean;
    failLastCastBeforePublish?: boolean;
    failCloseReconciliation?: boolean;
    retryCloseWithoutForce?: boolean;
  } = {}
): Promise<void> {
  const id = fixture.manifest.id;
  const commits = options.firstCommitAlreadyPublished ? fixture.commits.slice(1) : fixture.commits;
  for (const commit of commits) {
    const trusteeToken = tokens.trusteeTokens[commit.index - 1];
    if (trusteeToken === undefined) throw new Error("Missing trustee token");
    const response = await post(`/v1/elections/${id}/trustee-commit`, commit, trusteeToken);
    expect(response.response.status).toBe(200);
  }
  for (const shares of fixture.shares) {
    const trusteeToken = tokens.trusteeTokens[shares.index - 1];
    if (trusteeToken === undefined) throw new Error("Missing trustee token");
    const response = await post(`/v1/elections/${id}/trustee-shares`, shares, trusteeToken);
    expect(response.response.status).toBe(200);
  }
  const keys = fixture.credentials.map((credential) => encodeHex(credential.publicKey));
  const chunks = Math.ceil(keys.length / 20);
  for (let chunk = 0; chunk < chunks; chunk += 1) {
    const response = await post(
      `/v1/elections/${id}/credentials`,
      { chunk, of: chunks, keys: keys.slice(chunk * 20, (chunk + 1) * 20) },
      tokens.credentialToken
    );
    expect(response.response.status).toBe(200);
  }
  await openElection(fixture, tokens);
  for (let index = 0; index < fixture.ballots.length; index += 1) {
    const ballot = fixture.ballots[index];
    if (ballot === undefined) throw new Error("Missing fixture ballot");
    if (options.failLastCastBeforePublish && index === fixture.ballots.length - 1) {
      const interrupted = await request(`/v1/elections/${id}/cast`, {
        method: "POST",
        body: ballot,
        headers: { "x-test-proof-fault": "before-publish" }
      });
      expectError(interrupted, 503, "log_unavailable");
    } else {
      const response = await post(`/v1/elections/${id}/cast`, ballot);
      expect(response.response.status).toBe(200);
    }
  }
  if (options.failCloseReconciliation) {
    const interrupted = await request(`/v1/elections/${id}/close`, {
      method: "POST",
      body: { election: id, force: true },
      token: tokens.organizerToken,
      headers: { "x-test-proof-fault": "before-publish" }
    });
    expectError(interrupted, 503, "log_unavailable");
  }
  const closed = await closeElection(fixture, tokens, !options.retryCloseWithoutForce);
  expect(closed.response.status).toBe(200);
  const board = await request<Array<{ index: number; kind: string }>>(
    `/v1/elections/${id}/board?from=0&limit=200`
  );
  expect(board.response.status).toBe(200);
  const casts = board.body.filter((entry) => entry.kind === "ballot.cast");
  const closeEntry = board.body.find((entry) => entry.kind === "ballot.close");
  const lastCast = casts.at(-1);
  if (closeEntry === undefined || lastCast === undefined) {
    throw new Error("Missing cast or close entry");
  }
  expect(casts).toHaveLength(fixture.ballots.length);
  expect(lastCast.index).toBeLessThan(closeEntry.index);
  for (let trusteeIndex = 1; trusteeIndex <= fixture.manifest.trustees.k; trusteeIndex += 1) {
    const partial = fixture.partialBodies.get(trusteeIndex);
    const trusteeToken = tokens.trusteeTokens[trusteeIndex - 1];
    if (partial === undefined || trusteeToken === undefined) {
      throw new Error("Missing trustee partial or token");
    }
    const response = await post(`/v1/elections/${id}/partial-decrypt`, partial, trusteeToken);
    expect(response.response.status).toBe(200);
  }
  const summary = await request<{ verifierKey: string }>(`/v1/elections/${id}`);
  expect(summary.response.status).toBe(200);
  const exported = await request(`/v1/elections/${id}/export`);
  expect(exported.response.status).toBe(200);
  const verified = createElectionVerifier(
    exported.body as Parameters<typeof verifyElectionBundle>[0],
    summary.body.verifierKey
  );
  expect(verified).toEqual({ ok: true, errors: [], totals: fixture.totals });
  await verifyBundleInPython(exported.body, summary.body.verifierKey, fixture.totals);
}

function expectError(result: ApiResponse, status: number, error: string): void {
  expect(result.response.status).toBe(status);
  expect(result.body).toEqual({ error });
}

describe("ballot-api HTTP Worker", () => {
  beforeAll(async () => {
    miniflare = new Miniflare(
      convertV4MiniflareOptions({
        rootPath: repoRoot,
        workers: [
          {
            name: "ballot-api",
            scriptPath: resolve(repoRoot, "workers/ballot-api/dist/worker-bundle/index.js"),
            modules: true,
            compatibilityDate: "2026-08-22",
            bindings: {
              ALLOWED_ORIGINS: "https://abhnv.in/glass-ballot",
              PUBLIC_BASE: "https://abhnv.in/glass-ballot",
              TURNSTILE_SECRET: "test-turnstile-secret",
              ENVIRONMENT: "test",
              TEST_NOW: "150",
              TEST_CREDENTIAL_CHUNK_LIMIT: "20",
              TEST_PAGE_SIZE: "4"
            },
            durableObjects: {
              ROOMS: { className: "ElectionRoom", useSQLite: true }
            },
            serviceBindings: {
              PROOF: { name: "proof-core", entrypoint: "ProofCore" }
            },
            outboundService: async (request: Request) => {
              if (request.url !== "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
                return new Response(null, { status: 502 });
              }
              const form = new URLSearchParams(await request.text());
              return Response.json({ success: form.get("response") === "pass" });
            }
          },
          {
            name: "proof-core",
            scriptPath: resolve(repoRoot, "workers/proof-core/dist/worker-bundle/index.js"),
            modules: true,
            compatibilityDate: "2026-08-22",
            bindings: {
              LOG_MASTER_SEED: logMasterSeed,
              ROOT_SEED: rootSeed,
              READ_TOKEN_KEY: readTokenKey,
              ENVIRONMENT: "test",
              CF_ACCOUNT_ID: "test-account",
              CF_ANALYTICS_TOKEN: "test-token",
              WITNESSES: "[]",
              WITNESS_THRESHOLD: "0"
            },
            r2Buckets: { TILES: "ballot-api-test" },
            durableObjects: {
              SEQUENCER: { className: "Sequencer", useSQLite: true },
              REGISTRY: { className: "Registry", useSQLite: true }
            }
          }
        ]
      })
    );
  }, 120_000);

  beforeEach(async () => {
    await setProofBudget(false);
  });

  afterAll(async () => {
    if (miniflare !== undefined) await miniflare.dispose();
  });

  it("rejects expired election windows while allowing 60 seconds of clock skew", async () => {
    const expired = {
      ...fixtureManifest(1),
      id: "expired-close-election",
      opens: 50,
      closes: 89
    };
    const rejected = await request("/v1/elections", {
      method: "POST",
      body: { manifest: expired, "cf-turnstile-response": "pass" }
    });
    expectError(rejected, 400, "invalid_manifest");

    const skewed = {
      ...fixtureManifest(1),
      id: "clock-skew-close-election",
      opens: 50,
      closes: 100
    };
    const accepted = await request("/v1/elections", {
      method: "POST",
      body: { manifest: skewed, "cf-turnstile-response": "pass" }
    });
    expect(accepted.response.status).toBe(201);
  });

  it("returns a quota error when the write budget is frozen", async () => {
    await setProofBudget(true);
    const manifest = { ...fixtureManifest(1), id: "frozen-budget-election" };
    const fixture = await makeFixture(1, manifest);
    const result = await request("/v1/elections", {
      method: "POST",
      body: { manifest: fixture.manifest, "cf-turnstile-response": "pass" }
    });
    expectError(result, 503, "storage_quota_reached");

    await setProofBudget(false);
    const retriedTokens = await createElection(fixture);
    expect(retriedTokens.organizerToken).toEqual(expect.any(String));
    expect(retriedTokens.trusteeTokens).toHaveLength(fixture.manifest.trustees.n);
    expect(retriedTokens.credentialToken).toEqual(expect.any(String));

    const board = await request<Array<{ kind: string }>>(
      `/v1/elections/${manifest.id}/board?from=0&limit=10`
    );
    expect(board.response.status).toBe(200);
    expect(board.body.filter((entry) => entry.kind === "ballot.manifest")).toHaveLength(1);
  });

  it("runs the complete 25-voter HTTP flow and verifies the export in TypeScript and Python", async () => {
    const fixture = await makeFixture(25);
    const badCaptcha = await request("/v1/elections", {
      method: "POST",
      body: { manifest: fixture.manifest, "cf-turnstile-response": "fail" }
    });
    expectError(badCaptcha, 403, "turnstile_failed");

    const created = await request<Tokens>("/v1/elections", {
      method: "POST",
      body: { manifest: fixture.manifest, "cf-turnstile-response": "pass" },
      origin: "https://abhnv.in/glass-ballot"
    });
    expect(created.response.status).toBe(201);
    expect(created.response.headers.get("access-control-allow-origin")).toBe(
      "https://abhnv.in/glass-ballot"
    );
    expect(created.response.headers.get("access-control-allow-credentials")).toBeNull();
    expect(created.response.headers.get("content-security-policy")).toContain("default-src 'none'");
    const tokens = created.body;

    const blockedOrigin = await request("/v1/elections/election-2026", {
      origin: "https://evil.example"
    });
    expectError(blockedOrigin, 403, "origin_not_allowed");
    const preflight = await request("/v1/elections", {
      method: "OPTIONS",
      origin: "https://abhnv.in/glass-ballot"
    });
    expect(preflight.response.status).toBe(204);
    expect(preflight.response.headers.get("access-control-allow-credentials")).toBeNull();
    const missingElection = await request("/v1/elections/does-not-exist");
    expectError(missingElection, 404, "not_found");
    const unsupportedMethod = await request("/v1/elections/election-2026", {
      method: "DELETE"
    });
    expectError(unsupportedMethod, 405, "method_not_allowed");

    const duplicateCreate = await request("/v1/elections", {
      method: "POST",
      body: { manifest: fixture.manifest, "cf-turnstile-response": "fail" }
    });
    expectError(duplicateCreate, 409, "id_taken");

    const unauthorized = await post(
      "/v1/elections/election-2026/trustee-commit",
      fixture.commits[0],
      "wrong-token"
    );
    expectError(unauthorized, 401, "unauthorized");
    const sharesBeforeCommits = await post(
      "/v1/elections/election-2026/trustee-shares",
      fixture.shares[0],
      tokens.trusteeTokens[0]
    );
    expectError(sharesBeforeCommits, 409, "state_conflict");
    const wrongIndex = await post(
      "/v1/elections/election-2026/trustee-commit",
      fixture.commits[1],
      tokens.trusteeTokens[0]
    );
    expectError(wrongIndex, 409, "trustee_index");

    const oversized = await request("/v1/elections/election-2026/open", {
      method: "POST",
      rawBody: " ".repeat(65_537)
    });
    expectError(oversized, 413, "body_too_large");
    const wrongContentType = await request("/v1/elections/election-2026/open", {
      method: "POST",
      body: "{}",
      contentType: "text/plain"
    });
    expectError(wrongContentType, 415, "unsupported_media_type");

    for (const commit of [...fixture.commits].reverse()) {
      const token = tokens.trusteeTokens[commit.index - 1];
      if (token === undefined) throw new Error("Missing trustee token");
      const result = await post(`/v1/elections/election-2026/trustee-commit`, commit, token);
      expect(result.response.status).toBe(200);
    }
    const duplicateCommit = await post(
      "/v1/elections/election-2026/trustee-commit",
      fixture.commits[0],
      tokens.trusteeTokens[0]
    );
    expectError(duplicateCommit, 409, "duplicate_commit");

    for (const shares of fixture.shares) {
      const token = tokens.trusteeTokens[shares.index - 1];
      if (token === undefined) throw new Error("Missing trustee token");
      const result = await post(`/v1/elections/election-2026/trustee-shares`, shares, token);
      expect(result.response.status).toBe(200);
    }
    const credentialKeys = fixture.credentials.map((credential) => encodeHex(credential.publicKey));
    const firstChunk = await post(
      "/v1/elections/election-2026/credentials",
      { chunk: 0, of: 2, keys: credentialKeys.slice(0, 20) },
      tokens.credentialToken
    );
    expect(firstChunk.response.status).toBe(200);
    const finalChunk = await post(
      "/v1/elections/election-2026/credentials",
      { chunk: 1, of: 2, keys: credentialKeys.slice(20) },
      tokens.credentialToken
    );
    expect(finalChunk.response.status).toBe(200);

    const prematureCast = await post("/v1/elections/election-2026/cast", fixture.ballots[0]);
    expectError(prematureCast, 409, "state_conflict");

    const interruptedOpen = await request("/v1/elections/election-2026/open", {
      method: "POST",
      body: { election: fixture.manifest.id },
      token: tokens.organizerToken,
      headers: { "x-test-proof-fault": "publish-then-throw" }
    });
    expectError(interruptedOpen, 503, "log_unavailable");
    const opened = await post(
      "/v1/elections/election-2026/open",
      { election: fixture.manifest.id },
      tokens.organizerToken
    );
    expect(opened.response.status).toBe(200);

    const firstBallot = fixture.ballots[0];
    const firstCredential = firstBallot?.credential;
    if (firstBallot === undefined || firstCredential === undefined) {
      throw new Error("Missing first ballot");
    }
    const unknownCredential = await post("/v1/elections/election-2026/cast", {
      ...firstBallot,
      credential: "f".repeat(64)
    });
    expectError(unknownCredential, 422, "unknown_credential");
    const unknownBodyKey = await post("/v1/elections/election-2026/cast", {
      ...firstBallot,
      unexpected: true
    });
    expectError(unknownBodyKey, 422, "invalid_ballot");
    const badProof = await post("/v1/elections/election-2026/cast", {
      ...firstBallot,
      answers: firstBallot.answers.map((answer, index) =>
        index === 0
          ? {
              ...answer,
              choices: answer.choices.map((choice, choiceIndex) =>
                choiceIndex === 0
                  ? {
                      ...choice,
                      proof: choice.proof.map((proof, proofIndex) =>
                        proofIndex === 0 ? { ...proof, c: "00".repeat(32) } : proof
                      )
                    }
                  : choice
              )
            }
          : answer
      )
    });
    expectError(badProof, 422, "invalid_ballot");

    const responses = new Map<string, { index: number; tracker: string; receipt: unknown }>();
    for (let index = 0; index < fixture.ballots.length; index += 1) {
      const ballot = fixture.ballots[index];
      if (ballot === undefined) throw new Error("Missing fixture ballot");
      let cast: ApiResponse<{
        index: number;
        tracker: string;
        receipt: { checkpoint: string };
        checkpoint: string;
      }>;
      if (index === 0) {
        const interrupted = await request("/v1/elections/election-2026/cast", {
          method: "POST",
          body: ballot,
          ip: "203.0.113.10",
          headers: { "x-test-proof-fault": "publish-then-throw" }
        });
        expectError(interrupted, 503, "log_unavailable");
        const board = await request<Array<{ kind: string; body: unknown }>>(
          "/v1/elections/election-2026/board?from=0&limit=200"
        );
        expect(board.response.status).toBe(200);
        expect(board.body.filter((entry) => entry.kind === "ballot.cast")).toHaveLength(1);
        const tracker = ballotTracker(ballot);
        const recovered = await request<{
          index: number;
          receipt: { checkpoint: string };
        }>(`/v1/elections/election-2026/ballots/${encodeURIComponent(tracker)}`);
        cast = {
          response: recovered.response,
          body: { ...recovered.body, tracker, checkpoint: recovered.body.receipt.checkpoint }
        };
      } else {
        cast = await post<{
          index: number;
          tracker: string;
          receipt: { checkpoint: string };
          checkpoint: string;
        }>("/v1/elections/election-2026/cast", ballot);
      }
      expect(cast.response.status).toBe(200);
      responses.set(ballotTrackerDigest(ballot), cast.body);
      if (index === 0) {
        const idempotent = await post<{ index: number; tracker: string; receipt: unknown }>(
          "/v1/elections/election-2026/cast",
          ballot
        );
        expect(idempotent.response.status).toBe(200);
        expect(idempotent.body).toEqual(cast.body);

        const board = await request<Array<{ kind: string; body: unknown }>>(
          "/v1/elections/election-2026/board?from=0&limit=200"
        );
        const publicBallot = board.body.find((entry) => entry.kind === "ballot.cast")?.body;
        if (publicBallot === undefined) throw new Error("Missing public ballot");
        for (let replay = 0; replay < 40; replay += 1) {
          const repeated = await post("/v1/elections/election-2026/cast", publicBallot);
          expect([200, 409]).toContain(repeated.response.status);
        }
      }
      if (index === 1) {
        const stale = await post("/v1/elections/election-2026/cast", firstBallot);
        expectError(stale, 409, "stale_prev");
      }
    }
    expect(responses.size).toBe(30);

    const lastTracker = await request<{ lastTracker: string }>(
      `/v1/elections/election-2026/credentials/${firstCredential}/last`
    );
    expect(lastTracker.response.status).toBe(200);
    const finalFirstCredentialBallot = fixture.ballots.findLast(
      (ballot) => ballot.credential === firstCredential
    );
    if (finalFirstCredentialBallot === undefined) throw new Error("Missing final revote");
    expect(lastTracker.body.lastTracker).toBe(ballotTrackerDigest(finalFirstCredentialBallot));
    const firstResponse = responses.get(ballotTrackerDigest(firstBallot));
    if (firstResponse === undefined) throw new Error("Missing cast receipt");
    const lookup = await request<{ index: number; receipt: unknown }>(
      `/v1/elections/election-2026/ballots/${encodeURIComponent(firstResponse.tracker)}`
    );
    expect(lookup.response.status).toBe(200);
    expect(lookup.body.index).toBe(firstResponse.index);
    expect(lookup.body.receipt).toEqual(firstResponse.receipt);

    const beforeClose = await request("/v1/elections/election-2026/aggregates");
    expectError(beforeClose, 409, "state_conflict");
    const interruptedClose = await request("/v1/elections/election-2026/close", {
      method: "POST",
      body: { election: fixture.manifest.id, force: true },
      token: tokens.organizerToken,
      headers: { "x-test-proof-fault": "publish-then-throw" }
    });
    expectError(interruptedClose, 503, "log_unavailable");
    const castWhileClosing = await post("/v1/elections/election-2026/cast", firstBallot);
    expectError(castWhileClosing, 409, "state_conflict");
    const closed = await closeElection(fixture, tokens);
    expect(closed.response.status).toBe(200);
    const afterClose = await post("/v1/elections/election-2026/cast", firstBallot);
    expectError(afterClose, 409, "state_conflict");

    const partialBodyOne = fixture.partialBodies.get(1);
    if (partialBodyOne === undefined) throw new Error("Missing trustee partial");
    const invalidPartial = {
      ...partialBodyOne,
      decryptions: partialBodyOne.decryptions.map((item, index) =>
        index === 0 ? { ...item, proof: { ...item.proof, u: "00".repeat(32) } } : item
      )
    };
    const invalidPartialResponse = await post(
      "/v1/elections/election-2026/partial-decrypt",
      invalidPartial,
      tokens.trusteeTokens[0]
    );
    expectError(invalidPartialResponse, 422, "invalid_partial");
    const partialOne = await post(
      "/v1/elections/election-2026/partial-decrypt",
      fixture.partialBodies.get(1),
      tokens.trusteeTokens[0]
    );
    expect(partialOne.response.status).toBe(200);
    const duplicatePartial = await post(
      "/v1/elections/election-2026/partial-decrypt",
      fixture.partialBodies.get(1),
      tokens.trusteeTokens[0]
    );
    expectError(duplicatePartial, 409, "duplicate_partial");
    const partialTwo = await post(
      "/v1/elections/election-2026/partial-decrypt",
      fixture.partialBodies.get(2),
      tokens.trusteeTokens[1]
    );
    expect(partialTwo.response.status).toBe(200);

    const aggregateResponse = await request<Array<{ q: string; o: string; A: string; B: string }>>(
      "/v1/elections/election-2026/aggregates"
    );
    expect(aggregateResponse.response.status).toBe(200);
    const summary = await request<{
      verifierKey: string;
      status: string;
      counts: { casts: number; partialDecryptions: number };
    }>("/v1/elections/election-2026");
    expect(summary.response.status).toBe(200);
    expect(summary.body.status).toBe("complete");
    expect(summary.body.counts.casts).toBe(30);
    expect(summary.body.counts.partialDecryptions).toBe(2);

    const board = await request<Array<{ index: number; kind: string; t: number; body: unknown }>>(
      "/v1/elections/election-2026/board?from=0&limit=200"
    );
    expect(board.response.status).toBe(200);
    expect(board.body[0]).toMatchObject({ index: 0, kind: "ballot.manifest" });
    expect(board.body.filter((entry) => entry.kind === "ballot.cast")).toHaveLength(30);

    const exported = await request("/v1/elections/election-2026/export");
    expect(exported.response.status).toBe(200);
    if (miniflare === undefined) throw new Error("Miniflare is not initialized");
    const streamedResponse = await miniflare.dispatchFetch(
      "https://ballot.test/v1/elections/election-2026/export"
    );
    expect(await streamedResponse.text()).toBe(JSON.stringify(exported.body));
    const verified = createElectionVerifier(
      exported.body as Parameters<typeof verifyElectionBundle>[0],
      summary.body.verifierKey
    );
    expect(verified).toEqual({ ok: true, errors: [], totals: fixture.totals });
    await verifyBundleInPython(exported.body, summary.body.verifierKey, fixture.totals);
  });

  it("returns the creation tokens while the manifest append is pending", async () => {
    for (const [index, fault] of ["publish-then-throw", "before-publish"].entries()) {
      const manifest = { ...fixtureManifest(1), id: `creation-recovery-${index}` };
      const fixture = await makeFixture(1, manifest);
      const created = await request<Tokens & { logPending?: boolean }>("/v1/elections", {
        method: "POST",
        body: { manifest, "cf-turnstile-response": "pass" },
        headers: { "x-test-proof-fault": fault }
      });
      expect(created.response.status).toBe(202);
      expect(created.body.logPending).toBe(true);

      const pending = await request<{ logPending: boolean; checkpoint: string | null }>(
        `/v1/elections/${manifest.id}`,
        { headers: { "x-test-proof-fault": "before-publish" } }
      );
      expect(pending.response.status).toBe(200);
      expect(pending.body).toMatchObject({ logPending: true, checkpoint: null });

      const duplicate = await request("/v1/elections", {
        method: "POST",
        body: { manifest, "cf-turnstile-response": "pass" }
      });
      expectError(duplicate, 409, "id_taken");
      const reconciled = await request<{ logPending: boolean }>(`/v1/elections/${manifest.id}`);
      expect(reconciled.response.status).toBe(200);
      expect(reconciled.body.logPending).toBe(false);

      const firstCommit = fixture.commits[0];
      if (firstCommit === undefined) throw new Error("Missing first trustee commit");
      const trusteeToken = created.body.trusteeTokens[firstCommit.index - 1];
      if (trusteeToken === undefined) throw new Error("Missing trustee token");
      const committed = await post(
        `/v1/elections/${manifest.id}/trustee-commit`,
        firstCommit,
        trusteeToken
      );
      expect(committed.response.status).toBe(200);
      await finishElectionAndVerify(fixture, created.body, {
        firstCommitAlreadyPublished: true
      });
    }
  });

  it("reserves a pending manifest before reconciling concurrent duplicate creates", async () => {
    const manifest = { ...fixtureManifest(1), id: "concurrent-create-reservation" };
    const fixture = await makeFixture(1, manifest);
    const create = () =>
      request<Tokens & { logPending?: boolean }>("/v1/elections", {
        method: "POST",
        body: { manifest, "cf-turnstile-response": "pass" },
        headers: { "x-test-proof-fault": "before-publish" }
      });
    const results = await Promise.all([create(), create()]);
    expect(results.map((result) => result.response.status).sort()).toEqual([202, 409]);
    const pending = results.find((result) => result.response.status === 202);
    const duplicate = results.find((result) => result.response.status === 409);
    if (pending === undefined || duplicate === undefined) {
      throw new Error("Missing pending or duplicate creation response");
    }
    expect(pending.body.logPending).toBe(true);
    expectError(duplicate, 409, "id_taken");
    const reconciled = await request<{ logPending: boolean }>(`/v1/elections/${manifest.id}`);
    expect(reconciled.response.status).toBe(200);
    expect(reconciled.body.logPending).toBe(false);
    await finishElectionAndVerify(fixture, pending.body);
  });

  it("resumes a forced close without force after reconciling a pending cast", async () => {
    const manifest = { ...fixtureManifest(1), id: "pending-cast-close-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    expect(150).toBeLessThan(manifest.closes);
    await finishElectionAndVerify(fixture, tokens, {
      failLastCastBeforePublish: true,
      failCloseReconciliation: true,
      retryCloseWithoutForce: true
    });
  });

  it("reconciles a pending open before a close transition", async () => {
    const manifest = { ...fixtureManifest(1), id: "pending-open-close-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    await setUpCeremony(fixture, tokens);
    const interrupted = await request(`/v1/elections/${manifest.id}/open`, {
      method: "POST",
      body: { election: manifest.id },
      token: tokens.organizerToken,
      headers: { "x-test-proof-fault": "before-publish" }
    });
    expectError(interrupted, 503, "log_unavailable");
    const closed = await closeElection(fixture, tokens);
    expect(closed.response.status).toBe(200);
    const board = await request<Array<{ kind: string }>>(
      `/v1/elections/${manifest.id}/board?from=0&limit=200`
    );
    expect(board.response.status).toBe(200);
    expect(board.body.map((entry) => entry.kind)).toContain("ballot.open");
    expect(board.body.at(-1)?.kind).toBe("ballot.close");
  });

  it("rejects a degenerate joint key before appending the final trustee commitment", async () => {
    const manifest = { ...fixtureManifest(1), id: "degenerate-key-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    const precedingSum =
      fixture.secrets
        .slice(0, -1)
        .reduce((sum, secret) => sum + (secret.coefficients[0] ?? 0n), 0n) % SCALAR_ORDER;
    const finalSecret = fixture.secrets.at(-1);
    if (finalSecret === undefined) throw new Error("Missing final trustee secret");
    const coefficients = [
      (SCALAR_ORDER - precedingSum) % SCALAR_ORDER,
      ...finalSecret.coefficients.slice(1)
    ];
    const degenerateCommit = createTrusteeCommit(
      { ...finalSecret, coefficients },
      manifest,
      deterministicRandom("api-degenerate-joint-key")
    );

    for (const commit of fixture.commits.slice(0, -1)) {
      const token = tokens.trusteeTokens[commit.index - 1];
      if (token === undefined) throw new Error("Missing trustee token");
      const result = await post(`/v1/elections/${manifest.id}/trustee-commit`, commit, token);
      expect(result.response.status).toBe(200);
    }
    const token = tokens.trusteeTokens[degenerateCommit.index - 1];
    if (token === undefined) throw new Error("Missing trustee token");
    const rejected = await post(
      `/v1/elections/${manifest.id}/trustee-commit`,
      degenerateCommit,
      token
    );
    expectError(rejected, 422, "degenerate_key");
    const board = await request<Array<{ kind: string; body: unknown }>>(
      `/v1/elections/${manifest.id}/board?from=0&limit=200`
    );
    expect(board.body.filter((entry) => entry.kind === "ballot.trustee-commit")).toHaveLength(2);
  });

  it("returns receipts only for published entry indices", async () => {
    const manifest = { ...fixtureManifest(1), id: "entry-receipt-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    const manifestReceipt = await request<{
      index: number;
      receipt: { index: number; origin: string };
    }>(`/v1/elections/${manifest.id}/entries/0/receipt`);
    expect(manifestReceipt.response.status).toBe(200);
    expect(manifestReceipt.body.index).toBe(0);
    expect(manifestReceipt.body.receipt.index).toBe(0);
    expect(manifestReceipt.body.receipt.origin).toBe(`proof.abhnv.in/ballot/${manifest.id}`);

    for (const index of ["not-an-index", "-1", "9007199254740992"]) {
      const invalid = await request(`/v1/elections/${manifest.id}/entries/${index}/receipt`);
      expectError(invalid, 400, "invalid_index");
    }
    const unpublished = await request(`/v1/elections/${manifest.id}/entries/1/receipt`);
    expectError(unpublished, 404, "not_found");

    const commit = fixture.commits[0];
    const trusteeToken = tokens.trusteeTokens[0];
    if (commit === undefined || trusteeToken === undefined) {
      throw new Error("Missing first trustee commitment");
    }
    const appended = await post(
      `/v1/elections/${manifest.id}/trustee-commit`,
      commit,
      trusteeToken
    );
    expect(appended.response.status).toBe(200);
    const commitReceipt = await request<{ index: number; receipt: { index: number } }>(
      `/v1/elections/${manifest.id}/entries/1/receipt`
    );
    expect(commitReceipt.response.status).toBe(200);
    expect(commitReceipt.body.index).toBe(1);
    expect(commitReceipt.body.receipt.index).toBe(1);

    const method = await request(`/v1/elections/${manifest.id}/entries/0/receipt`, {
      method: "POST"
    });
    expect(method.response.status).toBe(405);
  });

  it("enforces per-credential cast rate limits", async () => {
    const manifest = { ...fixtureManifest(1), id: "rate-limit-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    await setUpCeremony(fixture, tokens, 20);
    await openElection(fixture, tokens);
    const credential = fixture.credentials[0];
    if (credential === undefined) throw new Error("Missing credential");
    const selection = Object.fromEntries(
      manifest.questions.map((question) => [
        question.id,
        question.options.slice(0, question.min).map((option) => option.id)
      ])
    );
    let previous = "";
    const ballots = Array.from({ length: 31 }, (_, index) => {
      const ballot = createBallot(
        manifest,
        jointElectionKey(fixture.commits),
        credential.seed,
        selection,
        deterministicRandom(`credential-rate-limit-${index}`),
        previous
      );
      previous = ballotTrackerDigest(ballot);
      return ballot;
    });
    for (const ballot of ballots.slice(0, 30)) {
      const result = await post(`/v1/elections/${manifest.id}/cast`, ballot);
      expect(result.response.status).toBe(200);
    }
    const limited = await post(`/v1/elections/${manifest.id}/cast`, ballots[30]);
    expectError(limited, 429, "rate_limited");
  });

  it("does not let invalid signatures exhaust a victim credential's rate limit", async () => {
    const manifest = { ...fixtureManifest(1), id: "rate-limit-spoof-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    await setUpCeremony(fixture, tokens, 20);
    await openElection(fixture, tokens);
    const ballot = fixture.ballots.find((candidate) => candidate.prev === "");
    if (ballot === undefined) throw new Error("Missing first ballot");
    const invalid = { ...ballot, sig: "00".repeat(64) };

    for (let index = 0; index < 40; index += 1) {
      const result = await post(
        `/v1/elections/${manifest.id}/cast`,
        invalid,
        undefined,
        `198.51.100.${index + 1}`
      );
      expectError(result, 422, "invalid_ballot");
    }

    const accepted = await post(`/v1/elections/${manifest.id}/cast`, ballot);
    expect(accepted.response.status).toBe(200);
  });

  it("enforces the per-IP cast rate limit for every attempt", async () => {
    const manifest = { ...fixtureManifest(1), id: "rate-limit-ip-election" };
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    await setUpCeremony(fixture, tokens, 20);
    await openElection(fixture, tokens);

    for (let index = 0; index < 120; index += 1) {
      const result = await post(`/v1/elections/${manifest.id}/cast`, {}, undefined, "203.0.113.11");
      expectError(result, 422, "invalid_ballot");
    }
    const limited = await post(`/v1/elections/${manifest.id}/cast`, {}, undefined, "203.0.113.11");
    expectError(limited, 429, "rate_limited");
  });

  it("rejects credential chunks that leave no slot for every remaining chunk", async () => {
    const manifest = { ...fixtureManifest(3), id: "chunk-feasibility-election" };
    const fixture = await makeFixture(3, manifest);
    const tokens = await createElection(fixture);
    for (const commit of fixture.commits) {
      const result = await post(
        `/v1/elections/${manifest.id}/trustee-commit`,
        commit,
        tokens.trusteeTokens[commit.index - 1]
      );
      expect(result.response.status).toBe(200);
    }
    for (const shares of fixture.shares) {
      const result = await post(
        `/v1/elections/${manifest.id}/trustee-shares`,
        shares,
        tokens.trusteeTokens[shares.index - 1]
      );
      expect(result.response.status).toBe(200);
    }
    const keys = fixture.credentials.map((credential) => encodeHex(credential.publicKey));
    const first = await post(
      `/v1/elections/${manifest.id}/credentials`,
      { chunk: 0, of: 3, keys: keys.slice(0, 1) },
      tokens.credentialToken
    );
    expect(first.response.status).toBe(200);
    const infeasible = await post(
      `/v1/elections/${manifest.id}/credentials`,
      { chunk: 1, of: 3, keys: keys.slice(1) },
      tokens.credentialToken
    );
    expectError(infeasible, 422, "credentials_invalid");
    const board = await request<Array<{ kind: string; body: unknown }>>(
      `/v1/elections/${manifest.id}/board?from=0&limit=200`
    );
    expect(board.body.filter((entry) => entry.kind === "ballot.credentials")).toHaveLength(1);
    for (const chunk of [1, 2]) {
      const result = await post(
        `/v1/elections/${manifest.id}/credentials`,
        { chunk, of: 3, keys: keys.slice(chunk, chunk + 1) },
        tokens.credentialToken
      );
      expect(result.response.status).toBe(200);
    }
  });

  it("keeps prototype-shaped question and option ids safe through tally publication", async () => {
    const manifest = { ...fixtureManifest(1), id: "prototype-election" };
    manifest.questions = [
      {
        id: "__proto__",
        title: "Prototype",
        min: 1,
        max: 1,
        options: [
          { id: "constructor", label: "Constructor" },
          { id: "safe", label: "Safe" }
        ]
      }
    ];
    const fixture = await makeFixture(1, manifest);
    const tokens = await createElection(fixture);
    await setUpCeremony(fixture, tokens);
    await openElection(fixture, tokens);
    for (const ballot of fixture.ballots) {
      const result = await post(`/v1/elections/${manifest.id}/cast`, ballot);
      expect(result.response.status).toBe(200);
    }
    expect((await closeElection(fixture, tokens)).response.status).toBe(200);
    for (const index of [1, 2]) {
      const partial = fixture.partialBodies.get(index);
      if (partial === undefined) throw new Error("Missing trustee partial");
      const result = await post(
        `/v1/elections/${manifest.id}/partial-decrypt`,
        partial,
        tokens.trusteeTokens[index - 1]
      );
      expect(result.response.status).toBe(200);
    }
    const exported = await request<{
      entries: Array<{ body: { totals?: Record<string, Record<string, number>> } }>;
    }>(`/v1/elections/${manifest.id}/export`);
    expect(exported.response.status).toBe(200);
    const resultEntry = exported.body.entries.at(-1);
    expect(resultEntry?.body.totals?.["__proto__"]?.constructor).toBe(1);
  });

  it("serializes 50 concurrent voter casts before close and verifies the completed export", async () => {
    const manifest = { ...fixtureManifest(50), id: "concurrent-election" };
    const fixture = await makeFixture(50, manifest);
    const tokens = await createElection(fixture);
    await setUpCeremony(fixture, tokens, 20);
    await openElection(fixture, tokens);
    const ballots = fixture.ballots.filter((ballot) => ballot.prev === "");
    expect(ballots).toHaveLength(50);
    expect(new Set(ballots.map((ballot) => ballot.credential)).size).toBe(50);
    const castResults = await Promise.all(
      ballots.map((ballot) =>
        post<{ index: number; tracker: string; receipt: unknown }>(
          `/v1/elections/${manifest.id}/cast`,
          ballot,
          undefined,
          "203.0.113.12"
        )
      )
    );
    expect(castResults.every((result) => result.response.status === 200)).toBe(true);
    const acceptedIndices = castResults.map((result) => result.body.index);
    expect(new Set(acceptedIndices).size).toBe(50);

    const closeResult = await closeElection(fixture, tokens);
    expect(closeResult.response.status).toBe(200);
    const closeIndex = closeResult.body.index;
    expect(acceptedIndices.every((index) => index < closeIndex)).toBe(true);

    const aggregate = aggregateLastBallots(manifest, ballots);
    const key = jointElectionKey(fixture.commits);
    const digest = manifestHash(manifest);
    for (const index of [1, 2]) {
      const secret = fixture.secretShares.get(index);
      if (secret === undefined) throw new Error("Missing trustee share");
      const partial = createPartialDecryptionBody(
        digest,
        key,
        index,
        secret,
        trusteeVerificationKey(fixture.commits, index),
        manifest,
        aggregate,
        deterministicRandom(`concurrent-partial-${index}`)
      );
      const response = await post(
        `/v1/elections/${manifest.id}/partial-decrypt`,
        partial,
        tokens.trusteeTokens[index - 1]
      );
      expect(response.response.status).toBe(200);
    }
    const summary = await request<{ verifierKey: string }>("/v1/elections/concurrent-election");
    const exported = await request("/v1/elections/concurrent-election/export");
    expect(summary.response.status).toBe(200);
    expect(exported.response.status).toBe(200);
    expect(
      createElectionVerifier(
        exported.body as Parameters<typeof verifyElectionBundle>[0],
        summary.body.verifierKey
      ).ok
    ).toBe(true);
  });
});
