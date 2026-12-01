import { afterEach, describe, expect, it, vi } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ballotTracker } from "@driped/ballot-crypto";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  encodeBase64,
  encodeEntry,
  encodeHex,
  formatCheckpoint,
  inclusionProof,
  jcsBytes,
  leafHash,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { api, assertBallotIdentity } from "../src/api/client";
import { createWorkerScriptPolicy, CryptoClient } from "../src/crypto/client";
import { verifyTrackerReceipt } from "../src/crypto/tracker";
import { verifySetupReceipts } from "../src/crypto/setup-receipts";
import { backupContextMatches, trusteeCommitmentMatches } from "../src/crypto/trustee-backup";
import { chunkCredentialKeys } from "../src/credential-chunks";
import { completeQuestionSelection } from "../src/utils";
import { clearTrusteeAccess, readTrusteeAccess, saveTrusteeAccess } from "../src/trustee-session";
import {
  clearOrganizerSession,
  creationWindowError,
  parseOrganizerKit,
  parseVoterCsv,
  saveOrganizerProgress,
  saveOrganizerToken
} from "../src/organizer-session";
import { finalizePagesHeaders } from "../scripts/finalize-pages-headers.mjs";
import type { BallotQuestion } from "../src/model";
import { selectionIsValid, takeCredentialFragment, toggleSelection } from "../src/utils";

const question: BallotQuestion = {
  id: "chair",
  title: "Chair",
  min: 1,
  max: 2,
  options: [
    { id: "avery", label: "Avery" },
    { id: "jordan", label: "Jordan" },
    { id: "sam", label: "Sam" }
  ]
};

const summary = {
  manifest: {
    v: 1,
    id: "garden-vote-2026",
    title: "Garden vote",
    org: "",
    questions: [
      {
        id: "chair",
        title: "Chair",
        min: 1,
        max: 1,
        options: [
          { id: "a", label: "A" },
          { id: "b", label: "B" }
        ]
      }
    ],
    opens: 1,
    closes: 2,
    trustees: { n: 3, k: 2 },
    trusteeNames: ["A", "B", "C"],
    voters: 3,
    clientBundleHash: "a".repeat(64)
  },
  status: "open",
  counts: {
    trusteeCommits: 3,
    trusteeShares: 3,
    credentialChunks: 1,
    credentials: 3,
    casts: 0,
    partialDecryptions: 0
  },
  checkpoint: null,
  origin: "https://log.example",
  verifierKey: "vkey",
  logPending: false
};

const trackerOrigin = "proof.abhnv.in/ballot/garden-vote-2026";
const trackerSeed = new Uint8Array(32).fill(0x42);
const trackerVerifierKey = verifierKeyForSeed("proof.abhnv.in/root", trackerSeed);

function trackerReceipt(body: unknown, committedBody = body) {
  const entry = encodeEntry({
    v: 1,
    kind: "ballot.cast",
    t: 1,
    c: encodeHex(sha256(jcsBytes(committedBody)))
  });
  const checkpoint = signNote(
    formatCheckpoint({
      origin: trackerOrigin,
      size: 1n,
      root: rootFromLeaves([leafHash(entry)]),
      extensions: []
    }),
    "proof.abhnv.in/root",
    trackerSeed
  );
  return {
    v: 1,
    origin: trackerOrigin,
    index: 0,
    entry: encodeBase64(entry),
    checkpoint,
    proof: []
  };
}

function setupReceipts(manifest: typeof summary.manifest, commits: unknown[]) {
  const origin = `proof.abhnv.in/ballot/${manifest.id}`;
  const seed = new Uint8Array(32).fill(0x53);
  const kinds = ["ballot.manifest", ...commits.map(() => "ballot.trustee-commit")];
  const bodies = [manifest, ...commits];
  const entries = bodies.map((body, index) =>
    encodeEntry({
      v: 1,
      kind: kinds[index] ?? "",
      t: index + 1,
      c: encodeHex(sha256(jcsBytes(body)))
    })
  );
  const root = rootFromLeaves(entries);
  const checkpoint = signNote(
    formatCheckpoint({ origin, size: BigInt(entries.length), root, extensions: [] }),
    "proof.abhnv.in/root",
    seed
  );
  return {
    origin,
    verifierKey: verifierKeyForSeed("proof.abhnv.in/root", seed),
    receipts: entries.map((entry, index) => ({
      v: 1 as const,
      origin,
      index,
      entry: encodeBase64(entry),
      checkpoint,
      proof: inclusionProof(index, entries.length, (position) =>
        leafHash(entries[Number(position)] ?? new Uint8Array())
      ).map(encodeBase64)
    }))
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("ballot selection", () => {
  it("enforces bounds, known option IDs, and uniqueness", () => {
    expect(selectionIsValid(question, [])).toBe(false);
    expect(selectionIsValid(question, ["avery"])).toBe(true);
    expect(selectionIsValid(question, ["avery", "jordan"])).toBe(true);
    expect(selectionIsValid(question, ["avery", "jordan", "sam"])).toBe(false);
    expect(selectionIsValid(question, ["avery", "avery"])).toBe(false);
    expect(selectionIsValid(question, ["unknown"])).toBe(false);
    expect(toggleSelection(question, ["avery"], "jordan")).toEqual(["avery", "jordan"]);
    expect(toggleSelection(question, ["avery", "jordan"], "sam")).toEqual(["avery", "jordan"]);
  });
});

describe("credential URL fragment", () => {
  it("strips a valid secret before returning it", () => {
    const replaceState = vi.fn();
    const secret = "A".repeat(43);
    expect(
      takeCredentialFragment(
        `#c=${secret}`,
        "/e/garden-vote-2026/vote",
        "?source=invite",
        replaceState
      )
    ).toBe(secret);
    expect(replaceState).toHaveBeenCalledWith("/e/garden-vote-2026/vote?source=invite");
  });

  it("strips malformed secrets too, but never returns them", () => {
    const replaceState = vi.fn();
    expect(takeCredentialFragment("#c=not-a-secret", "/e/demo/vote", "", replaceState)).toBeNull();
    expect(replaceState).toHaveBeenCalledOnce();
  });
});

describe("API runtime guards", () => {
  it("accepts known response shapes and rejects unknown fields", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify(summary), { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    await expect(api.summary("garden-vote-2026")).resolves.toEqual(summary);
    expect(fetch.mock.calls[0]?.[1]).toMatchObject({
      cache: "no-store",
      referrerPolicy: "no-referrer"
    });

    fetch.mockResolvedValueOnce(
      new Response(JSON.stringify({ ...summary, surprise: true }), { status: 200 })
    );
    await expect(api.summary("garden-vote-2026")).rejects.toMatchObject({
      code: "invalid_response"
    });
  });

  it("accepts a strictly shaped entry receipt response", async () => {
    const receipt = trackerReceipt(summary.manifest);
    const fetch = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ index: 0, receipt }), { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    await expect(api.entryReceipt("garden-vote-2026", 0)).resolves.toEqual({
      index: 0,
      receipt
    });
    expect(fetch.mock.calls[0]?.[0]).toBe(
      "https://ballot-api.abhnv.in/v1/elections/garden-vote-2026/entries/0/receipt"
    );

    fetch.mockResolvedValueOnce(
      new Response(JSON.stringify({ index: 0, receipt, surprise: true }), { status: 200 })
    );
    await expect(api.entryReceipt("garden-vote-2026", 0)).rejects.toMatchObject({
      code: "invalid_response"
    });
  });
});

describe("voter setup receipts", () => {
  it("binds manifest and trustee commits to their signed log positions", () => {
    const commits = Array.from({ length: summary.manifest.trustees.n }, (_, index) => ({
      index: index + 1,
      key: `trustee-${index + 1}`
    }));
    const proof = setupReceipts(summary.manifest, commits);
    const input = {
      manifest: summary.manifest,
      commits,
      setupReceipts: proof.receipts,
      verifierKey: proof.verifierKey,
      origin: proof.origin,
      minCosigners: 0
    };

    expect(() => verifySetupReceipts(input)).not.toThrow();
    expect(() =>
      verifySetupReceipts({
        ...input,
        setupReceipts: input.setupReceipts.map((receipt, index) =>
          index === 1 ? { ...receipt, index: 0 } : receipt
        )
      })
    ).toThrow("Setup receipt 1 has an unexpected log index.");
    expect(() =>
      verifySetupReceipts({
        ...input,
        commits: [{ ...commits[0], key: "changed" }, ...commits.slice(1)]
      })
    ).toThrow("Setup receipt 1 did not verify as ballot.trustee-commit.");
    expect(() => verifySetupReceipts({ ...input, verifierKey: "wrong-key" })).toThrow(
      "Setup receipt 0 did not verify as ballot.manifest."
    );
    expect(() => verifySetupReceipts({ ...input, origin: `${proof.origin}/other` })).toThrow(
      "Setup receipt 0 did not verify as ballot.manifest."
    );
  });
});

describe("Turnstile integration", () => {
  it("sends the response field only when a widget token is supplied", async () => {
    const tokenKit = {
      organizerToken: "A".repeat(43),
      trusteeTokens: ["B".repeat(43)],
      credentialToken: "C".repeat(43)
    };
    const requests: RequestInit[] = [];
    vi.stubGlobal("fetch", async (_input: RequestInfo | URL, init?: RequestInit) => {
      requests.push(init ?? {});
      return new Response(JSON.stringify(tokenKit), { status: 201 });
    });

    await api.createElection(summary.manifest, "turnstile-token");
    await api.createElection(summary.manifest);

    expect(JSON.parse(requests[0]?.body as string)).toEqual({
      manifest: summary.manifest,
      "cf-turnstile-response": "turnstile-token"
    });
    expect(JSON.parse(requests[1]?.body as string)).toEqual({ manifest: summary.manifest });
  });

  it("adds Cloudflare CSP sources and policy only when the sitekey is configured", () => {
    const source =
      "Content-Security-Policy: script-src 'self'; connect-src 'self' __BALLOT_API_ORIGIN__; " +
      "frame-ancestors 'none'; trusted-types glass-worker";
    const withoutWidget = finalizePagesHeaders(source, "http://127.0.0.1:8787", "");
    expect(withoutWidget).toBe(
      "Content-Security-Policy: script-src 'self'; connect-src 'self' http://127.0.0.1:8787; " +
        "frame-ancestors 'none'; trusted-types glass-worker"
    );
    const withWidget = finalizePagesHeaders(source, "http://127.0.0.1:8787", "site-key");
    expect(withWidget).toContain("script-src 'self' https://challenges.cloudflare.com");
    expect(withWidget).toContain("frame-src https://challenges.cloudflare.com");
    expect(withWidget).toContain("trusted-types glass-worker glass-turnstile");
  });

  it("loads Vite production env values when finalizing Pages headers", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vote-pages-headers-"));
    const headersPath = join(directory, "dist", "_headers");
    const source =
      "Content-Security-Policy: script-src 'self'; connect-src 'self' __BALLOT_API_ORIGIN__; " +
      "frame-ancestors 'none'; trusted-types glass-worker";
    const script = fileURLToPath(new URL("../scripts/finalize-pages-headers.mjs", import.meta.url));
    const env = { ...process.env, MODE: "production" };
    delete env.VITE_BALLOT_API;
    delete env.VITE_TURNSTILE_SITEKEY;
    try {
      await mkdir(join(directory, "dist"));
      await writeFile(headersPath, source);
      await writeFile(
        join(directory, ".env.production"),
        "VITE_BALLOT_API=https://api-from-env.example/path\n" +
          "VITE_TURNSTILE_SITEKEY=site-key-from-env\n"
      );
      execFileSync(process.execPath, [script], { cwd: directory, env });
      const finalized = await readFile(headersPath, "utf8");
      expect(finalized).toContain("connect-src 'self' https://api-from-env.example");
      expect(finalized).toContain("script-src 'self' https://challenges.cloudflare.com");
      expect(finalized).toContain("frame-src https://challenges.cloudflare.com");
      expect(finalized).toContain("trusted-types glass-worker glass-turnstile");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("writes directory-targeted subpath rewrites to the host config", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vote-pages-subpath-"));
    const distPath = join(directory, "dist");
    const hostConfigPath = join(directory, "dist-host");
    const script = fileURLToPath(new URL("../scripts/finalize-pages-headers.mjs", import.meta.url));
    const env = {
      ...process.env,
      MODE: "production",
      VITE_BASE_PATH: "/glass-ballot/"
    };
    delete env.VITE_BALLOT_API;
    delete env.VITE_TURNSTILE_SITEKEY;
    try {
      await mkdir(distPath);
      await writeFile(
        join(distPath, "_headers"),
        "/*\n  Content-Security-Policy: default-src 'self'\n"
      );
      await writeFile(join(distPath, "_redirects"), "/old  /old.html  301\n");
      execFileSync(process.execPath, [script], { cwd: directory, env });

      expect(await readFile(join(hostConfigPath, "_redirects"), "utf8")).toBe(
        [
          "/glass-ballot/organize  /glass-ballot/  200",
          "/glass-ballot/trustee/*  /glass-ballot/  200",
          "/glass-ballot/e/*  /glass-ballot/  200",
          ""
        ].join("\n")
      );
      await expect(readFile(join(distPath, "_headers"))).rejects.toMatchObject({ code: "ENOENT" });
      await expect(readFile(join(distPath, "_redirects"))).rejects.toMatchObject({
        code: "ENOENT"
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

describe("ballot log identity", () => {
  it("requires the route origin and enforces a configured verifier pin", () => {
    expect(() =>
      assertBallotIdentity("garden-vote-2026", "proof.abhnv.in/ballot/other", "vkey")
    ).toThrow("origin_mismatch");
    expect(() =>
      assertBallotIdentity(
        "garden-vote-2026",
        "proof.abhnv.in/ballot/garden-vote-2026",
        "api-key",
        "pinned-key"
      )
    ).toThrow("verifier_key_mismatch");
    expect(() =>
      assertBallotIdentity(
        "garden-vote-2026",
        "proof.abhnv.in/ballot/garden-vote-2026",
        "pinned-key",
        "pinned-key"
      )
    ).not.toThrow();
  });
});

describe("typed crypto RPC", () => {
  it("correlates replies by request ID and forwards progress", async () => {
    class FakeWorker extends EventTarget {
      sent: unknown = null;
      postMessage(message: unknown) {
        this.sent = message;
      }
      terminate() {}
      reply(data: unknown) {
        this.dispatchEvent(new MessageEvent("message", { data }));
      }
    }
    const worker = new FakeWorker();
    const client = new CryptoClient(worker as unknown as Worker);
    const onProgress = vi.fn();
    const result = client.call("manifest.validate", { manifest: summary.manifest }, onProgress);
    const sent = worker.sent as { id: number; method: string };
    worker.reply({
      kind: "progress",
      id: sent.id,
      progress: { completed: 1, total: 1, question: "chair", option: "A" }
    });
    worker.reply({ id: sent.id, ok: true, value: true });
    await expect(result).resolves.toBe(true);
    expect(sent.method).toBe("manifest.validate");
    expect(onProgress).toHaveBeenCalledOnce();
    client.terminate();
  });
});

describe("Trusted Types worker policy", () => {
  it("permits only the exact same-origin bundled worker URL", () => {
    const workerUrl = new URL("https://vote.example/assets/worker-a1b2.js");
    let rule: ((value: string) => string) | undefined;
    const policy = {
      createPolicy(name: string, rules: { createScriptURL(value: string): string }) {
        expect(name).toBe("glass-worker");
        rule = rules.createScriptURL;
        return { createScriptURL: (value: string) => rules.createScriptURL(value) };
      }
    };
    const created = createWorkerScriptPolicy(workerUrl, workerUrl.origin, policy);

    expect(created?.createScriptURL(workerUrl.href)).toBe(workerUrl.href);
    expect(() => rule?.("https://vote.example/assets/other.js")).toThrow();
    expect(() => createWorkerScriptPolicy(workerUrl, "https://attacker.example", policy)).toThrow();
    expect(createWorkerScriptPolicy(workerUrl, workerUrl.origin)).toBeUndefined();
  });
});

describe("credential upload batching", () => {
  it("keeps 5,000 credentials within request-size and chunk-count limits", () => {
    const keys = Array.from({ length: 5_000 }, (_, index) => index.toString(16).padStart(64, "0"));
    const chunks = chunkCredentialKeys(keys, keys.length);

    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.length).toBeLessThanOrEqual(keys.length);
    expect(chunks.flat()).toEqual(keys);
    let cumulative = 0;
    for (const [index, chunk] of chunks.entries()) {
      expect(chunk.length).toBeGreaterThan(0);
      expect(chunk.length).toBeLessThanOrEqual(1_000);
      cumulative += chunk.length;
      expect(cumulative + (chunks.length - index - 1)).toBeLessThanOrEqual(keys.length);
      expect(
        new TextEncoder().encode(JSON.stringify({ chunk: index, of: chunks.length, keys: chunk }))
          .byteLength
      ).toBeLessThanOrEqual(60 * 1024);
    }
    expect(cumulative).toBe(keys.length);
  });
});

describe("optional question selection", () => {
  it("sends an empty answer for every untouched optional question", () => {
    const questions = [
      {
        id: "required",
        title: "Required question",
        min: 1,
        max: 1,
        options: [{ id: "yes", label: "Yes" }]
      },
      {
        id: "optional",
        title: "Optional question",
        min: 0,
        max: 1,
        options: [{ id: "no", label: "No" }]
      }
    ];
    expect(completeQuestionSelection(questions, { required: ["yes"] })).toEqual({
      required: ["yes"],
      optional: []
    });
  });
});

describe("trustee session access", () => {
  it("restores the token and seat and clears both when switching", () => {
    const values = new Map<string, string>();
    const storage = {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key)
    };
    const token = "A".repeat(43);
    saveTrusteeAccess(storage, "garden-vote-2026", token, "2");
    expect(readTrusteeAccess(storage, "garden-vote-2026", 3)).toEqual({
      token,
      index: "2"
    });
    clearTrusteeAccess(storage, "garden-vote-2026");
    expect(readTrusteeAccess(storage, "garden-vote-2026", 3)).toEqual({
      token: "",
      index: "1"
    });
  });
});

describe("organizer access kits", () => {
  it("strictly validates the downloaded kit shape and credentials", () => {
    const value = {
      election: "garden-vote-2026",
      organizerToken: "A".repeat(43),
      trusteeTokens: ["B".repeat(43), "C".repeat(43)],
      credentialToken: "D".repeat(43)
    };
    expect(parseOrganizerKit(value)).toEqual({
      election: value.election,
      kit: {
        organizerToken: value.organizerToken,
        trusteeTokens: value.trusteeTokens,
        credentialToken: value.credentialToken
      }
    });
    expect(() => parseOrganizerKit({ ...value, extra: true })).toThrow("Access kit is invalid");
    expect(() => parseOrganizerKit({ ...value, organizerToken: "short" })).toThrow(
      "Access kit is invalid"
    );
  });

  it("parses a sequential voters CSV bound to the election", () => {
    const secret = "A".repeat(43);
    const publicKey = "ab".repeat(32);
    const csv = [
      '"voter","credential","private_link"',
      `"1","${publicKey}","https://vote.example/e/garden-vote-2026/vote#c=${secret}"`
    ].join("\r\n");
    expect(parseVoterCsv(csv, "garden-vote-2026")).toEqual([{ publicKey, secret }]);
    expect(() => parseVoterCsv(csv, "other-vote-2026")).toThrow("Voters file is invalid");
  });

  it("clears the saved organizer token and matching wizard progress", () => {
    const values = new Map<string, string>();
    const storage = {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key)
    };
    saveOrganizerToken(storage, "garden-vote-2026", "A".repeat(43));
    saveOrganizerProgress(storage, "garden-vote-2026", 3);
    clearOrganizerSession(storage, "garden-vote-2026");
    expect(storage.getItem("organizer:garden-vote-2026")).toBeNull();
    expect(storage.getItem("organizer-progress")).toBeNull();
  });

  it("rejects close times within five minutes and windows that close before opening", () => {
    expect(creationWindowError(900, 1300, 1000)).toBe(
      "Election must close at least five minutes from now."
    );
    expect(creationWindowError(1400, 1400, 1000)).toBe("Election close must be after it opens.");
    expect(creationWindowError(900, 1301, 1000)).toBeNull();
  });
});

describe("trustee backup binding", () => {
  it("rejects a different election context and a different published commitment", () => {
    const context = {
      electionId: "garden-vote-2026",
      manifestDigest: "ab".repeat(32),
      trusteeIndex: 2
    };
    expect(backupContextMatches(context, context)).toBe(true);
    expect(backupContextMatches({ ...context, trusteeIndex: 1 }, context)).toBe(false);
    expect(backupContextMatches({ ...context, electionId: "other-vote-2026" }, context)).toBe(
      false
    );
    expect(backupContextMatches({ ...context, manifestDigest: "cd".repeat(32) }, context)).toBe(
      false
    );
    expect(
      trusteeCommitmentMatches(
        { index: 2, K: ["aa", "bb"], E: "cc", pok: [] },
        { index: 2, K: ["aa", "bb"], E: "cc", pok: ["different proof randomness"] }
      )
    ).toBe(true);
    expect(
      trusteeCommitmentMatches(
        { index: 2, K: ["aa", "bb"], E: "cc", pok: [] },
        { index: 2, K: ["aa", "bb"], E: "dd", pok: [] }
      )
    ).toBe(false);
  });
});

describe("tracker receipt verification", () => {
  const body = {
    v: 1,
    election: "garden-vote-2026",
    credential: "a".repeat(64),
    prev: "",
    answers: [],
    sig: "b".repeat(128)
  };

  it("rejects an unrelated signed receipt", () => {
    const otherBody = { ...body, credential: "c".repeat(64) };
    const result = verifyTrackerReceipt({
      tracker: ballotTracker(body as never),
      ballot: body,
      receipt: trackerReceipt(otherBody),
      expectedIndex: 0,
      verifierKey: trackerVerifierKey,
      origin: trackerOrigin,
      minCosigners: 0
    });
    expect(result.ok).toBe(false);
  });

  it("rejects a signed entry whose commitment does not match the body", () => {
    const result = verifyTrackerReceipt({
      tracker: ballotTracker(body as never),
      ballot: body,
      receipt: trackerReceipt(body, { ...body, credential: "c".repeat(64) }),
      expectedIndex: 0,
      verifierKey: trackerVerifierKey,
      origin: trackerOrigin,
      minCosigners: 0
    });
    expect(result.ok).toBe(false);
  });
});
