import { env as workerEnv } from "cloudflare:workers";
import { SELF } from "cloudflare:test";
import {
  encodeEntry,
  formatCheckpoint,
  parseCheckpoint,
  signNote,
  verifyCheckpoint
} from "@driped/proof";
import { afterEach, describe, expect, it, vi } from "vitest";
import { signingSeed, verifierKeyForOrigin } from "../src/keys.js";
import { parseWitnessRequestBody, runScheduled } from "../src/cron.js";
import type { Env } from "../src/types.js";
import {
  handleAddCheckpoint,
  witnessVerifierKey,
  type WitnessEnv,
  type WitnessRecord,
  type WitnessStateStore
} from "../../witness/src/protocol.js";

const env = workerEnv as unknown as Env;
const rootOrigin = "proof.abhnv.in/root";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

class MemoryStore implements WitnessStateStore {
  private readonly records = new Map<string, WitnessRecord>();

  async get(origin: string): Promise<WitnessRecord | undefined> {
    return this.records.get(origin);
  }

  async put(origin: string, record: WitnessRecord): Promise<void> {
    this.records.set(origin, record);
  }
}

function makeEntry(): Uint8Array {
  return encodeEntry({ v: 1, kind: "cron.test", t: 1_700_000_000, c: "a".repeat(64) });
}

function stubR2UsageFetch(): void {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      Response.json({
        data: {
          viewer: {
            accounts: [
              {
                r2OperationsAdaptiveGroups: [],
                r2StorageAdaptiveGroups: []
              }
            ]
          }
        }
      })
    )
  );
}

function scheduledTestEnv(
  budget: {
    readsFrozen: boolean;
    writesFrozen: boolean;
    reasons: string[];
    storageBytes: number;
    classA: number;
    classB: number;
    checkedAt: number;
  },
  audit: Env["AUDIT"]
): { env: Env; listOrigins: ReturnType<typeof vi.fn> } {
  const registry = {
    getR2Budget: vi.fn(async () => budget),
    listOrigins: vi.fn(async () => []),
    getOrigin: vi.fn(async () => undefined),
    setR2Budget: vi.fn(async () => undefined)
  };
  const env = {
    AUDIT: audit,
    CF_ACCOUNT_ID: "test-account",
    CF_ANALYTICS_TOKEN: "test-token",
    ENVIRONMENT: "test",
    REGISTRY: {
      idFromName: vi.fn(() => "registry"),
      get: vi.fn(() => registry)
    },
    TILES: { get: vi.fn(async () => null) },
    WITNESSES: "[]",
    WITNESS_THRESHOLD: "0"
  } as unknown as Env;
  return { env, listOrigins: registry.listOrigins };
}

function runScheduledWithoutAudit(
  controller: ScheduledController,
  scheduledEnv: Env
): Promise<void> {
  return runScheduled(controller, Object.assign({}, scheduledEnv, { AUDIT: undefined }) as Env);
}

describe("proof-core scheduled root and witness flow", () => {
  it("calls the Audit RPC once on a five-minute boundary through waitUntil", async () => {
    const now = 300_000;
    const audit = { runScheduled: vi.fn(async () => undefined) };
    const budget = {
      readsFrozen: false,
      writesFrozen: false,
      reasons: [],
      storageBytes: 0,
      classA: 0,
      classB: 0,
      checkedAt: now
    };
    const { env, listOrigins } = scheduledTestEnv(budget, audit);
    const pending: Promise<unknown>[] = [];
    const waitUntil = vi.fn((promise: Promise<unknown>) => pending.push(promise));
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    stubR2UsageFetch();

    await runScheduled({ scheduledTime: now } as ScheduledController, env, {
      waitUntil
    } as unknown as ExecutionContext);
    await Promise.all(pending);

    expect(audit.runScheduled).toHaveBeenCalledExactlyOnceWith(now);
    expect(waitUntil).toHaveBeenCalledOnce();
    expect(listOrigins).toHaveBeenCalledOnce();
  });

  it("does not call the Audit RPC on a non-boundary minute", async () => {
    const now = 360_000;
    const audit = { runScheduled: vi.fn(async () => undefined) };
    const budget = {
      readsFrozen: false,
      writesFrozen: false,
      reasons: [],
      storageBytes: 0,
      classA: 0,
      classB: 0,
      checkedAt: now
    };
    const { env } = scheduledTestEnv(budget, audit);
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    stubR2UsageFetch();

    await runScheduled({ scheduledTime: now } as ScheduledController, env);

    expect(audit.runScheduled).not.toHaveBeenCalled();
  });

  it("logs a throwing Audit RPC and continues the Proof Core run", async () => {
    const now = 300_000;
    const audit = {
      runScheduled: vi.fn(async () => {
        throw new Error("audit failure");
      })
    };
    const budget = {
      readsFrozen: false,
      writesFrozen: false,
      reasons: [],
      storageBytes: 0,
      classA: 0,
      classB: 0,
      checkedAt: now
    };
    const { env, listOrigins } = scheduledTestEnv(budget, audit);
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    stubR2UsageFetch();

    await expect(
      runScheduled({ scheduledTime: now } as ScheduledController, env)
    ).resolves.toBeUndefined();

    expect(audit.runScheduled).toHaveBeenCalledExactlyOnceWith(now);
    expect(error).toHaveBeenCalledWith("Audit scheduled work failed", expect.any(Error));
    expect(listOrigins).toHaveBeenCalledOnce();
  });

  it("calls the Audit RPC before returning for a frozen R2 budget", async () => {
    const now = 300_000;
    const audit = { runScheduled: vi.fn(async () => undefined) };
    const budget = {
      readsFrozen: true,
      writesFrozen: true,
      reasons: ["storage_limit"],
      storageBytes: 9_500_000_000,
      classA: 0,
      classB: 0,
      checkedAt: now
    };
    const { env, listOrigins } = scheduledTestEnv(budget, audit);
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("Analytics fetch disabled in this test");
      })
    );

    await runScheduled({ scheduledTime: now } as ScheduledController, env);

    expect(audit.runScheduled).toHaveBeenCalledExactlyOnceWith(now);
    expect(listOrigins).not.toHaveBeenCalled();
  });

  it("skips foreign Registry rows without throwing", async () => {
    const now = 300_000;
    const legacyOrigin = `${["proof", "driped", "in"].join(".")}/app/old-test`;
    const budget = {
      readsFrozen: false,
      writesFrozen: false,
      reasons: [],
      storageBytes: 0,
      classA: 0,
      classB: 0,
      checkedAt: now
    };
    const { env, listOrigins } = scheduledTestEnv(budget, undefined);
    listOrigins.mockImplementation(
      async () =>
        [
          {
            origin: legacyOrigin,
            visibility: "public",
            size: 1n,
            root: new Uint8Array(32),
            updated_at: now,
            last_root_logged_size: 0n,
            last_cosigned_root_size: 0n,
            last_seen_size: 0n,
            last_seen_root: new Uint8Array(32)
          }
        ] as never[]
    );
    stubR2UsageFetch();

    await expect(
      runScheduledWithoutAudit({ scheduledTime: now } as ScheduledController, env)
    ).resolves.toBeUndefined();
    expect(listOrigins).toHaveBeenCalledOnce();
  });

  it("anchors changed logs and accepts two distinct witness cosignatures", async () => {
    const logOrigin = "proof.abhnv.in/ballot/cron-witness";
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    await sequencer.enqueue(logOrigin, [makeEntry()]);

    const configs = [
      { name: "witness-1.abhnv.in", seed: "01".repeat(32), host: "witness-1.test" },
      { name: "witness-2.abhnv.in", seed: "02".repeat(32), host: "witness-2.test" },
      { name: "witness-3.abhnv.in", seed: "03".repeat(32), host: "witness-3.test", fail: true }
    ];
    const witnessEntries = configs.map(({ name, seed, host }) => ({
      name,
      url: `https://${host}`,
      vkey: witnessVerifierKey(seed, name)
    }));
    const rootVkey = verifierKeyForOrigin(rootOrigin, env);
    const stores = new Map(configs.map(({ name }) => [name, new MemoryStore()]));
    const requestSizes = new Map<string, string[]>();
    const fetchStub = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const request = new Request(input, init);
        const host = new URL(request.url).hostname;
        if (host === "api.cloudflare.com") {
          return Response.json({
            data: {
              viewer: {
                accounts: [{ r2OperationsAdaptiveGroups: [], r2StorageAdaptiveGroups: [] }]
              }
            }
          });
        }
        const witness = configs.find((candidate) => candidate.host === host);
        if (witness === undefined || witness.fail === true) {
          return new Response("witness unavailable", { status: 500 });
        }
        const requestBody = await request.clone().text();
        const requestedSizes = requestSizes.get(host) ?? [];
        requestedSizes.push(requestBody.split("\n", 1)[0]?.slice("old ".length) ?? "");
        requestSizes.set(host, requestedSizes);
        const store = stores.get(witness.name);
        if (store === undefined) throw new Error("Missing witness test store");
        if (witness.name === "witness-2.abhnv.in" && requestedSizes.length === 1) {
          const parsed = parseWitnessRequestBody(requestBody);
          const current = parseCheckpoint(parsed.checkpoint);
          await store.put(rootOrigin, { size: current.size, root: current.root });
          return new Response(current.size.toString(), {
            status: 409,
            headers: { "content-type": "text/x.tlog.size" }
          });
        }
        const witnessEnv: WitnessEnv = {
          LOGS: JSON.stringify([{ origin: rootOrigin, vkey: rootVkey }]),
          WITNESS_SEED: witness.seed,
          WITNESS_NAME: witness.name
        };
        return handleAddCheckpoint(request, witnessEnv, store);
      }
    );
    vi.stubGlobal("fetch", fetchStub);

    const cronEnv = {
      ...env,
      WITNESSES: JSON.stringify(witnessEntries),
      WITNESS_THRESHOLD: "2"
    };
    await runScheduledWithoutAudit({} as ScheduledController, cronEnv);
    const checkpointObject = await env.TILES.get("root/checkpoint");
    expect(checkpointObject).not.toBeNull();
    const signedRoot = await checkpointObject!.text();
    const verified = verifyCheckpoint(
      signedRoot,
      [rootVkey],
      witnessEntries.map((entry) => entry.vkey),
      { minCosigners: 2 }
    );
    expect(verified.cosigners.map((cosigner) => cosigner.name).sort()).toEqual([
      "witness-1.abhnv.in",
      "witness-2.abhnv.in"
    ]);
    expect(() =>
      verifyCheckpoint(
        signedRoot,
        [rootVkey],
        witnessEntries.map((entry) => entry.vkey),
        {
          minCosigners: 3
        }
      )
    ).toThrow(/enough trusted cosignatures/u);
    const retrySizes = requestSizes.get("witness-2.test");
    expect(retrySizes).toHaveLength(2);
    expect(BigInt(retrySizes?.[1] ?? "0")).toBeGreaterThan(BigInt(retrySizes?.[0] ?? "0"));
    expect(BigInt(retrySizes?.[1] ?? "0")).toBe(verified.checkpoint.size);
    expect(fetchStub).toHaveBeenCalledTimes(5);
  });

  it("does not overwrite a newer root checkpoint after witness signing", async () => {
    const logOrigin = "proof.abhnv.in/ballot/root-rollback";
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    await sequencer.enqueue(logOrigin, [makeEntry()]);
    const configs = [
      { name: "rollback-1.abhnv.in", seed: "11".repeat(32), host: "rollback-1.test" },
      { name: "rollback-2.abhnv.in", seed: "12".repeat(32), host: "rollback-2.test" }
    ];
    const witnessEntries = configs.map(({ name, seed, host }) => ({
      name,
      url: `https://${host}`,
      vkey: witnessVerifierKey(seed, name)
    }));
    const rootVkey = verifierKeyForOrigin(rootOrigin, env);
    const stores = new Map(configs.map(({ name }) => [name, new MemoryStore()]));
    const rootSequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(rootOrigin));
    let newerCheckpoint = "";
    const fetchStub = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const request = new Request(input, init);
        if (new URL(request.url).hostname === "api.cloudflare.com") {
          return Response.json({
            data: {
              viewer: {
                accounts: [{ r2OperationsAdaptiveGroups: [], r2StorageAdaptiveGroups: [] }]
              }
            }
          });
        }
        const witness = configs.find(
          (candidate) => candidate.host === new URL(request.url).hostname
        );
        if (witness === undefined) return new Response("unknown witness", { status: 500 });
        const store = stores.get(witness.name);
        if (store === undefined) throw new Error("Missing witness test store");
        const witnessEnv: WitnessEnv = {
          LOGS: JSON.stringify([{ origin: rootOrigin, vkey: rootVkey }]),
          WITNESS_SEED: witness.seed,
          WITNESS_NAME: witness.name
        };
        const response = await handleAddCheckpoint(request, witnessEnv, store);
        if (witness.name === "rollback-2.abhnv.in") {
          await rootSequencer.enqueue(rootOrigin, [makeEntry()]);
          const object = await env.TILES.get("root/checkpoint");
          if (object === null) throw new Error("New root checkpoint was not published");
          newerCheckpoint = await object.text();
        }
        return response;
      }
    );
    vi.stubGlobal("fetch", fetchStub);

    const cronEnv = {
      ...env,
      WITNESSES: JSON.stringify(witnessEntries),
      WITNESS_THRESHOLD: "2"
    };
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    const previousCosignedSize =
      (await registry.getOrigin(rootOrigin))?.last_cosigned_root_size ?? 0n;
    await runScheduledWithoutAudit({} as ScheduledController, cronEnv);

    const checkpointObject = await env.TILES.get("root/checkpoint");
    expect(checkpointObject).not.toBeNull();
    expect(await checkpointObject!.text()).toBe(newerCheckpoint);
    expect(parseCheckpoint(newerCheckpoint).size).toBeGreaterThan(previousCosignedSize);
    expect((await registry.getOrigin(rootOrigin))?.last_cosigned_root_size).toBe(
      previousCosignedSize
    );
  });

  it("anchors a signed source checkpoint that is newer than the registry snapshot", async () => {
    const logOrigin = "proof.abhnv.in/ballot/newer-source-checkpoint";
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    await sequencer.enqueue(logOrigin, [makeEntry()]);
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    const snapshot = await registry.getOrigin(logOrigin);
    expect(snapshot?.size).toBe(1n);

    const newerCheckpoint = signNote(
      formatCheckpoint({
        origin: logOrigin,
        size: 2n,
        root: new Uint8Array(32).fill(0x42),
        extensions: []
      }),
      logOrigin,
      signingSeed(logOrigin, env)
    );
    await env.TILES.put("ballot/newer-source-checkpoint/checkpoint", newerCheckpoint);
    const previousRootSize = (await registry.getOrigin(rootOrigin))?.size ?? 0n;

    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          data: {
            viewer: {
              accounts: [{ r2OperationsAdaptiveGroups: [], r2StorageAdaptiveGroups: [] }]
            }
          }
        })
      )
    );
    await runScheduledWithoutAudit(
      { scheduledTime: Math.ceil(Date.now() / 3_600_000) * 3_600_000 } as ScheduledController,
      {
        ...env,
        WITNESSES: "[]",
        WITNESS_THRESHOLD: "0"
      }
    );

    expect((await registry.getOrigin(logOrigin))?.last_root_logged_size).toBe(2n);
    expect((await registry.getOrigin(rootOrigin))?.size).toBeGreaterThan(previousRootSize);
  });

  it("retries an uncosigned root checkpoint until the witness quorum recovers", async () => {
    const logOrigin = "proof.abhnv.in/ballot/quorum-retry";
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    await sequencer.enqueue(logOrigin, [makeEntry()]);
    const configs = [
      { name: "quorum-1.abhnv.in", seed: "04".repeat(32), host: "quorum-1.test" },
      { name: "quorum-2.abhnv.in", seed: "05".repeat(32), host: "quorum-2.test" },
      { name: "quorum-3.abhnv.in", seed: "06".repeat(32), host: "quorum-3.test" }
    ];
    const witnessEntries = configs.map(({ name, seed, host }) => ({
      name,
      url: `https://${host}`,
      vkey: witnessVerifierKey(seed, name)
    }));
    const rootVkey = verifierKeyForOrigin(rootOrigin, env);
    const stores = new Map(configs.map(({ name }) => [name, new MemoryStore()]));
    let recovered = false;
    const fetchStub = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const request = new Request(input, init);
        const host = new URL(request.url).hostname;
        if (host === "api.cloudflare.com") {
          return Response.json({
            data: {
              viewer: {
                accounts: [{ r2OperationsAdaptiveGroups: [], r2StorageAdaptiveGroups: [] }]
              }
            }
          });
        }
        const witness = configs.find((candidate) => candidate.host === host);
        if (witness === undefined || (!recovered && witness.name !== configs[0]?.name)) {
          return new Response("witness unavailable", { status: 500 });
        }
        const witnessEnv: WitnessEnv = {
          LOGS: JSON.stringify([{ origin: rootOrigin, vkey: rootVkey }]),
          WITNESS_SEED: witness.seed,
          WITNESS_NAME: witness.name
        };
        const store = stores.get(witness.name);
        if (store === undefined) throw new Error("Missing witness test store");
        return handleAddCheckpoint(request, witnessEnv, store);
      }
    );
    vi.stubGlobal("fetch", fetchStub);
    const cronEnv = {
      ...env,
      WITNESSES: JSON.stringify(witnessEntries),
      WITNESS_THRESHOLD: "2"
    };
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    const lastCosignedSize = (await registry.getOrigin(rootOrigin))?.last_cosigned_root_size ?? 0n;

    await runScheduledWithoutAudit({} as ScheduledController, cronEnv);
    const rootObject = await env.TILES.get("root/checkpoint");
    expect(rootObject).not.toBeNull();
    const unsignedRoot = await rootObject!.text();
    expect(
      verifyCheckpoint(
        unsignedRoot,
        [rootVkey],
        witnessEntries.map((entry) => entry.vkey)
      ).cosigners
    ).toHaveLength(0);
    expect((await registry.getOrigin(rootOrigin))?.last_cosigned_root_size).toBe(lastCosignedSize);

    recovered = true;
    await runScheduledWithoutAudit({} as ScheduledController, cronEnv);
    const cosignedObject = await env.TILES.get("root/checkpoint");
    expect(cosignedObject).not.toBeNull();
    const verified = verifyCheckpoint(
      await cosignedObject!.text(),
      [rootVkey],
      witnessEntries.map((entry) => entry.vkey),
      { minCosigners: 2 }
    );
    expect(verified.cosigners.length).toBeGreaterThanOrEqual(2);
    expect((await registry.getOrigin(rootOrigin))?.last_cosigned_root_size).toBe(
      verified.checkpoint.size
    );
  });

  it("records an alert when a signed checkpoint changes root without changing size", async () => {
    const logOrigin = "proof.abhnv.in/ballot/monitor-alert";
    const sequencer = env.SEQUENCER.get(env.SEQUENCER.idFromName(logOrigin));
    await sequencer.enqueue(logOrigin, [makeEntry()]);
    const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
    const previousRootSize = (await registry.getOrigin(rootOrigin))?.size ?? 0n;
    const forged = signNote(
      formatCheckpoint({
        origin: logOrigin,
        size: 1n,
        root: new Uint8Array(32).fill(0x7f),
        extensions: []
      }),
      logOrigin,
      signingSeed(logOrigin, env)
    );
    await env.TILES.put("ballot/monitor-alert/checkpoint", forged);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          data: {
            viewer: {
              accounts: [{ r2OperationsAdaptiveGroups: [], r2StorageAdaptiveGroups: [] }]
            }
          }
        })
      )
    );
    await runScheduledWithoutAudit(
      { scheduledTime: Math.ceil(Date.now() / 3_600_000) * 3_600_000 } as ScheduledController,
      {
        ...env,
        WITNESSES: "[]",
        WITNESS_THRESHOLD: "0"
      }
    );

    const response = await SELF.fetch("https://proof.abhnv.in/alerts");
    const alerts = (await response.json()) as Array<{ origin: string; message: string }>;
    expect(
      alerts.some(
        (alert) =>
          alert.origin === logOrigin && alert.message.includes("root changed without a size change")
      )
    ).toBe(true);
    expect(
      alerts.some(
        (alert) =>
          alert.origin === logOrigin && alert.message.includes("does not match registry metadata")
      )
    ).toBe(true);
    expect((await registry.getOrigin(logOrigin))?.last_root_logged_size).toBe(0n);
    expect((await registry.getOrigin(rootOrigin))?.size ?? 0n).toBe(previousRootSize);
    expect(parseCheckpoint(forged).size).toBe(1n);
  });
});
