import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../src/api/client";
import { CryptoClient } from "../src/crypto/client";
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
