import { sha256 } from "@noble/hashes/sha2.js";
import {
  consistencyProofFromTiles,
  decodeBase64,
  encodeBase64,
  encodeEntry,
  encodeHex,
  parseCheckpoint,
  verifyCheckpoint,
  verifyConsistency,
  type Hash
} from "@driped/proof";
import { isCurrentOrigin, originPath, ROOT_ORIGIN } from "./origins.js";
import { verifierKeyForOrigin } from "./keys.js";
import { parseWitnesses } from "./witness-config.js";
import type { Env, RegistryOrigin, WitnessConfig } from "./types.js";
import {
  evaluateBudget,
  fetchR2Usage,
  freshBudgetState,
  r2BudgetLimits,
  usageUnknownBudget
} from "./r2-budget.js";

interface TreeReader {
  readTiles(paths: readonly string[]): Promise<Uint8Array[]>;
}

function registry(env: Env) {
  return env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
}

function readTiles(env: Env, origin: string): TreeReader {
  const prefix = originPath(origin);
  return {
    async readTiles(paths) {
      const objects = await Promise.all(paths.map((path) => env.TILES.get(`${prefix}/${path}`)));
      return Promise.all(
        objects.map(async (object) => {
          if (object === null) throw new Error("A required hash tile is missing");
          return new Uint8Array(await object.arrayBuffer());
        })
      );
    }
  };
}

async function checkpointText(env: Env, origin: string): Promise<string> {
  const object = await env.TILES.get(`${originPath(origin)}/checkpoint`);
  if (object === null) throw new Error(`Checkpoint missing for ${origin}`);
  return new TextDecoder().decode(await object.arrayBuffer());
}

async function monitorOrigins(
  env: Env,
  origins: RegistryOrigin[],
  controller: ScheduledController
): Promise<void> {
  const store = registry(env);
  const fullSweep = new Date(controller.scheduledTime).getUTCMinutes() === 0;
  for (const origin of origins) {
    if (!isCurrentOrigin(origin.origin)) continue;
    if (!fullSweep && origin.size === origin.last_seen_size) continue;
    try {
      const checkpoint = parseCheckpoint(await checkpointText(env, origin.origin));
      const oldSize = origin.last_seen_size;
      const oldRoot = origin.last_seen_root;
      if (checkpoint.size < oldSize) throw new Error("Checkpoint size regressed");
      if (checkpoint.size === oldSize) {
        if (!checkpoint.root.every((byte, index) => byte === oldRoot[index])) {
          throw new Error("Checkpoint root changed without a size change");
        }
      } else {
        const proof = await consistencyProofFromTiles(
          oldSize,
          checkpoint.size,
          readTiles(env, origin.origin)
        );
        if (!verifyConsistency(oldSize, checkpoint.size, oldRoot, checkpoint.root, proof)) {
          throw new Error("Consistency proof does not verify");
        }
      }
      await store.observe(origin.origin, checkpoint.size, checkpoint.root);
    } catch (error) {
      await store.addAlert(
        origin.origin,
        error instanceof Error ? error.message : "Consistency check failed"
      );
    }
  }
}

function addCosignatureLine(checkpoint: string, line: string): string {
  return `${checkpoint.trimEnd()}\n${line.trim()}\n`;
}

async function witnessRequest(
  env: Env,
  witness: WitnessConfig,
  oldSize: bigint,
  newSize: bigint,
  checkpoint: string,
  reader: TreeReader
): Promise<string | null> {
  let requestedOldSize = oldSize;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (requestedOldSize > newSize) return null;
    const proof = await consistencyProofFromTiles(requestedOldSize, newSize, reader);
    const proofLines = proof.map(encodeBase64).join("\n");
    const body =
      proof.length === 0
        ? `old ${requestedOldSize}\n\n${checkpoint}`
        : `old ${requestedOldSize}\n${proofLines}\n\n${checkpoint}`;
    const base = witness.url.replace(/\/+$/u, "");
    const response = await fetch(`${base}/add-checkpoint`, {
      method: "POST",
      headers: { "content-type": "text/plain; charset=utf-8" },
      body,
      signal: AbortSignal.timeout(15_000)
    });
    if (response.status === 409 && attempt === 0) {
      const currentSize = (await response.text()).trim();
      if (!/^(0|[1-9][0-9]*)$/u.test(currentSize)) return null;
      requestedOldSize = BigInt(currentSize);
      continue;
    }
    if (!response.ok) return null;
    const line = (await response.text()).trim();
    return line.startsWith("— ") ? line : null;
  }
  return null;
}

async function cosignRootCheckpoint(
  env: Env,
  checkpoint: string,
  oldSize: bigint,
  witnesses: WitnessConfig[],
  threshold: number
): Promise<boolean> {
  const parsed = parseCheckpoint(checkpoint);
  const rootKey = verifierKeyForOrigin(ROOT_ORIGIN, env);
  const keySet = witnesses.map((witness) => witness.vkey);
  const lines: string[] = [];
  for (const witness of witnesses) {
    try {
      const line = await witnessRequest(
        env,
        witness,
        oldSize,
        parsed.size,
        checkpoint,
        readTiles(env, ROOT_ORIGIN)
      );
      if (line === null) continue;
      const candidate = addCosignatureLine(checkpoint, line);
      verifyCheckpoint(candidate, [rootKey], keySet, { now: Date.now() / 1000 });
      lines.push(line);
    } catch {
      continue;
    }
  }
  const cosigned = lines.reduce(addCosignatureLine, checkpoint);
  const verified = verifyCheckpoint(cosigned, [rootKey], keySet, {
    now: Date.now() / 1000
  });
  if (verified.cosigners.length < threshold) {
    await registry(env).addAlert(
      ROOT_ORIGIN,
      `Witness quorum failed: received ${verified.cosigners.length}, required ${threshold}`
    );
    return false;
  }
  const checkpointKey = `${originPath(ROOT_ORIGIN)}/checkpoint`;
  const currentObject = await env.TILES.get(checkpointKey);
  if (currentObject === null || parseCheckpoint(await currentObject.text()).size !== parsed.size) {
    return false;
  }
  const written = await env.TILES.put(checkpointKey, cosigned, {
    onlyIf: { etagMatches: currentObject.etag },
    httpMetadata: { cacheControl: "public, max-age=2, no-transform" }
  });
  return written !== null;
}

export async function runScheduled(
  controller: ScheduledController,
  env: Env,
  ctx?: ExecutionContext
): Promise<void> {
  const store = registry(env);
  const now = Number.isSafeInteger(controller.scheduledTime)
    ? controller.scheduledTime
    : Date.now();
  if (env.AUDIT !== undefined && Math.floor(now / 60_000) % 5 === 0) {
    try {
      const auditRun = env.AUDIT.runScheduled(now).catch((error: unknown) => {
        console.error("Audit scheduled work failed", error);
      });
      if (ctx === undefined) await auditRun;
      else ctx.waitUntil(auditRun);
    } catch (error) {
      console.error("Audit scheduled work failed", error);
    }
  }
  let budget = usageUnknownBudget();
  let usage: Awaited<ReturnType<typeof fetchR2Usage>> | undefined;
  try {
    usage = await fetchR2Usage(env, now);
  } catch (error) {
    console.error("Failed to refresh R2 usage budget", error);
  }
  if (usage !== undefined) {
    budget = evaluateBudget(usage, r2BudgetLimits(env));
    try {
      await store.setR2Budget(budget);
    } catch (error) {
      console.error("Failed to persist R2 usage budget", error);
      budget = usageUnknownBudget(budget);
    }
  } else {
    try {
      budget = await store.getR2Budget();
    } catch (error) {
      console.error("Failed to load R2 usage budget", error);
    }
  }
  budget = freshBudgetState(budget, env, now);
  if (budget.readsFrozen || budget.writesFrozen) return;

  const origins = await store.listOrigins();
  await monitorOrigins(env, origins, controller);

  const changed = origins.filter(
    (origin) =>
      isCurrentOrigin(origin.origin) &&
      origin.origin !== ROOT_ORIGIN &&
      origin.size > origin.last_root_logged_size
  );
  const rootRecord = await store.getOrigin(ROOT_ORIGIN);
  const oldRootSize = rootRecord?.last_cosigned_root_size ?? 0n;
  const validChanged: Array<{ origin: string; size: bigint }> = [];
  const entries: Uint8Array[] = [];
  for (const origin of changed) {
    try {
      const signedCheckpoint = await checkpointText(env, origin.origin);
      const verified = verifyCheckpoint(signedCheckpoint, [
        verifierKeyForOrigin(origin.origin, env)
      ]);
      const checkpoint = verified.checkpoint;
      if (
        checkpoint.origin !== origin.origin ||
        checkpoint.size < origin.size ||
        (checkpoint.size === origin.size &&
          !checkpoint.root.every((byte, index) => byte === origin.root[index]))
      ) {
        throw new Error("Checkpoint does not match registry metadata");
      }
      validChanged.push({ origin: origin.origin, size: checkpoint.size });
      entries.push(
        encodeEntry({
          v: 1,
          kind: "root.checkpoint",
          t: Math.floor(Date.now() / 1000),
          c: encodeHex(sha256(new TextEncoder().encode(verified.note.body)))
        })
      );
    } catch (error) {
      await store.addAlert(
        origin.origin,
        error instanceof Error ? error.message : "Source checkpoint verification failed"
      );
    }
  }
  if (entries.length > 0) {
    const rootSeedStub = env.SEQUENCER.get(env.SEQUENCER.idFromName(ROOT_ORIGIN));
    await rootSeedStub.enqueue(ROOT_ORIGIN, entries);
    for (const origin of validChanged) await store.markRootLogged(origin.origin, origin.size);
  }

  const rootObject = await env.TILES.get(`${originPath(ROOT_ORIGIN)}/checkpoint`);
  if (rootObject === null) return;
  const newRootCheckpoint = new TextDecoder().decode(await rootObject.arrayBuffer());
  const rootCheckpoint = parseCheckpoint(newRootCheckpoint);
  if (rootCheckpoint.size <= oldRootSize) return;
  const witnesses = parseWitnesses(env.WITNESSES);
  const configuredThreshold = Number(env.WITNESS_THRESHOLD ?? "2");
  const threshold =
    Number.isInteger(configuredThreshold) && configuredThreshold >= 0 ? configuredThreshold : 2;
  if (await cosignRootCheckpoint(env, newRootCheckpoint, oldRootSize, witnesses, threshold)) {
    await store.markRootCosigned(rootCheckpoint.size);
  }
}

export function parseWitnessRequestBody(body: string): {
  oldSize: bigint;
  proof: Hash[];
  checkpoint: string;
} {
  const lines = body.split("\n");
  const match = /^old (0|[1-9][0-9]*)$/u.exec(lines[0] ?? "");
  const separator = lines.indexOf("", 1);
  if (match === null || separator < 1 || separator >= lines.length - 1) {
    throw new Error("Invalid tlog-witness request body");
  }
  const oldSize = BigInt(match[1] ?? "0");
  const proof = lines.slice(1, separator).map((line) => decodeBase64(line));
  if (proof.some((hash) => hash.length !== 32)) throw new Error("Invalid consistency proof hash");
  return { oldSize, proof, checkpoint: lines.slice(separator + 1).join("\n") };
}
