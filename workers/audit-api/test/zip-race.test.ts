import { env } from "cloudflare:test";
import {
  encodeBase64,
  formatCheckpoint,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { verifyAuditBundleBytes } from "../../../packages/verify-cli/src/audit-bundle.js";
import { createExport, createLog, createTenant, getExport } from "../src/data.js";
import { processAuditExport } from "../src/export.js";
import type { Env, ProofCoreClient } from "../src/types.js";

const now = 1_700_000_000_000;
const seed = new Uint8Array(32).fill(3);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("Audit ZIP delivery", () => {
  it("keeps the ready archive after concurrent zip deliveries", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-zip-race-1234";
    const exportId = crypto.randomUUID();
    const origin = `proof.driped.in/audit/${logId}`;
    const verifierKey = verifierKeyForSeed(origin, seed);
    const root = rootFromLeaves([]);
    const checkpoint = signNote(
      formatCheckpoint({ origin, size: 0n, root, extensions: [] }),
      origin,
      seed
    );
    await createTenant(tenantId, "zip-race", "Zip race", "owner", "zip-race-console", now, env.DB);
    await createLog(tenantId, logId, "Zip race", "commit", 400, now, env.DB);
    await createExport(
      exportId,
      tenantId,
      logId,
      undefined,
      undefined,
      JSON.stringify({
        phase: "zip",
        part: 0,
        entryPart: 0,
        parts: [],
        entryParts: [],
        checkpoint,
        proof: [],
        verifierKey,
        size: 0,
        root: encodeBase64(root),
        manifestTo: null
      }),
      now,
      env.DB
    );
    const testEnv = Object.assign(Object.create(env), {
      PROOF: {} as ProofCoreClient,
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(8)),
      AUDIT_EXPORT: { send: vi.fn(async () => undefined) }
    }) as Env;
    await Promise.allSettled([
      processAuditExport(testEnv, { exportId }),
      processAuditExport(testEnv, { exportId })
    ]);
    const exported = await getExport(tenantId, logId, exportId, env.DB);
    expect(exported?.state).toBe("ready");
    if (exported?.objectKey === null || exported === null) throw new Error("missing ready export");
    const object = await env.EVENTS.get(exported.objectKey);
    expect(object).not.toBeNull();
    if (object === null) throw new Error("missing ready archive object");
    expect(
      verifyAuditBundleBytes(new Uint8Array(await object.arrayBuffer()), verifierKey)
    ).toMatchObject({
      eventCount: 0,
      checkpointSize: 0
    });
    const objects = await env.EVENTS.list({ prefix: `exports/${tenantId}/${logId}/${exportId}/` });
    expect(objects.objects.filter((item) => item.key.endsWith(".zip"))).toHaveLength(1);
  });
});
