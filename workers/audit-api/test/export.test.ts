import { env } from "cloudflare:test";
import {
  encodeBase64,
  formatCheckpoint,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { unzipSync } from "fflate";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  MAX_AUDIT_BUNDLE_BYTES,
  verifyAuditBundleBytes
} from "../../../packages/verify-cli/src/audit-bundle.js";
import { createExport, createLog, createTenant, getExport, insertEvents } from "../src/data.js";
import { processAuditExport } from "../src/export.js";
import { auditEntry } from "../src/queue.js";
import type { AuditEventRow, Env, ProofCoreClient } from "../src/types.js";

const now = 1_700_000_000_000;
const seed = new Uint8Array(32).fill(3);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("Audit background exports", () => {
  it("finishes a 1,000-event export over multiple invocations", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-export-1234";
    const exportId = crypto.randomUUID();
    const origin = `proof.driped.in/audit/${logId}`;
    const verifierKey = verifierKeyForSeed(origin, seed);
    await createTenant(
      tenantId,
      "export-tenant",
      "Export",
      "owner",
      "export-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Export", "commit", 400, now, env.DB);
    const rows: AuditEventRow[] = Array.from({ length: 1000 }, (_, index) => ({
      tenantId,
      logId,
      eventId: `event-${index}`,
      mode: "commit",
      commitment: index.toString(16).padStart(64, "0"),
      eventTs: now + index * 1000,
      actor: null,
      action: null,
      resource: null,
      source: null,
      seq: null,
      subjectHash: null,
      dekGeneration: 0,
      status: "integrated",
      logIndex: index,
      createdAt: now,
      expiresAt: now + 400 * 86_400_000
    }));
    for (let offset = 0; offset < rows.length; offset += 100) {
      await insertEvents(rows.slice(offset, offset + 100), env.DB);
    }
    const entries = rows.map((row) => auditEntry(row.commitment, row.eventTs));
    const checkpoint = signNote(
      formatCheckpoint({
        origin,
        size: BigInt(rows.length),
        root: rootFromLeaves(entries),
        extensions: []
      }),
      origin,
      seed
    );
    const proof: ProofCoreClient = {
      r2Budget: async () => ({
        writesFrozen: false,
        readsFrozen: false,
        reasons: [],
        storageBytes: 0,
        classA: 0,
        classB: 0,
        checkedAt: Date.now()
      }),
      append: async () => [],
      receipt: async () => {
        throw new Error("unused");
      },
      verifierKey: async () => verifierKey,
      consistency: async () => ({ checkpoint, proof: [] }),
      signReadUrl: async () => ""
    };
    const sent = vi.fn(async () => undefined);
    const testEnv = Object.assign(Object.create(env), {
      PROOF: proof,
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(8)),
      AUDIT_EXPORT: { send: sent }
    }) as Env;
    await createExport(
      exportId,
      tenantId,
      logId,
      undefined,
      undefined,
      JSON.stringify({
        phase: "events",
        lastIndex: -1,
        part: 0,
        count: 0,
        maxIndex: 999,
        createdBefore: now,
        checkpoint,
        proof: [],
        verifierKey,
        size: 1000,
        root: encodeBase64(rootFromLeaves(entries)),
        manifestTo: now + 999 * 1000
      }),
      now,
      env.DB
    );

    await processAuditExport(testEnv, { exportId });
    const appended = rows[999];
    if (appended === undefined) throw new Error("missing test event");
    await insertEvents(
      [{ ...appended, eventId: "late-event", commitment: "f".repeat(64), logIndex: 1000 }],
      env.DB
    );
    let exported = await getExport(tenantId, logId, exportId, env.DB);
    for (let attempt = 0; attempt < 10 && exported?.state === "building"; attempt += 1) {
      await processAuditExport(testEnv, { exportId });
      exported = await getExport(tenantId, logId, exportId, env.DB);
    }

    expect(exported?.state).toBe("ready");
    expect(sent.mock.calls.length).toBeGreaterThanOrEqual(4);
    if (exported?.objectKey === null || exported === null) throw new Error("missing export ZIP");
    const object = await env.EVENTS.get(exported.objectKey);
    if (object === null) throw new Error("missing ZIP object");
    const bundle = new Uint8Array(await object.arrayBuffer());
    expect(verifyAuditBundleBytes(bundle, verifierKey)).toMatchObject({
      eventCount: 1000,
      checkpointSize: 1000
    });
    const files = unzipSync(bundle);
    const manifest = JSON.parse(new TextDecoder().decode(files["manifest.json"])) as {
      checkpointSize: number;
      checkpointRoot: string;
    };
    const eventPartBytes = files["parts/part-0.jsonl"];
    if (eventPartBytes === undefined) throw new Error("missing event part");
    const eventPart = JSON.parse(
      new TextDecoder().decode(eventPartBytes).split("\n", 1)[0] ?? ""
    ) as { index: number };
    expect(manifest).toMatchObject({ checkpointSize: 1000 });
    expect(encodeBase64(rootFromLeaves(entries))).toBe(manifest.checkpointRoot);
    expect(eventPart.index).toBe(0);
    expect(Object.keys(files)).toContain("entries.jsonl");
    expect(
      JSON.parse(new TextDecoder().decode(files["manifest.json"] ?? new Uint8Array()))
    ).toMatchObject({
      to: now + 999 * 1000
    });
    const objects = await env.EVENTS.list({ prefix: `exports/${tenantId}/${logId}/${exportId}/` });
    expect(objects.objects.filter((object) => object.key.endsWith(".zip"))).toHaveLength(1);
  });

  it("fails an export before ZIP creation when its stored size exceeds the verifier limit", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-export-too-large";
    const exportId = crypto.randomUUID();
    await createTenant(
      tenantId,
      "large-export-tenant",
      "Large export",
      "owner",
      "large-export-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Large export", "commit", 400, now, env.DB);
    await createExport(
      exportId,
      tenantId,
      logId,
      undefined,
      undefined,
      JSON.stringify({
        phase: "zip",
        part: 1,
        entryPart: 0,
        parts: [{ size: MAX_AUDIT_BUNDLE_BYTES, hash: "a".repeat(64) }],
        entryParts: [],
        checkpoint: "checkpoint",
        proof: [],
        verifierKey: "key",
        size: 1,
        root: encodeBase64(new Uint8Array(32)),
        manifestTo: null
      }),
      now,
      env.DB
    );

    await expect(processAuditExport(env as Env, { exportId })).resolves.toBeUndefined();
    expect(await getExport(tenantId, logId, exportId, env.DB)).toMatchObject({
      state: "failed",
      errorCode: "export_too_large"
    });
  });
});
