import { env } from "cloudflare:test";
import {
  decodeBase64,
  encodeBase64,
  encodeHex,
  formatCheckpoint,
  leafHash,
  parseCheckpoint,
  signNote,
  verifyConsistency,
  verifyReceipt,
  verifierKeyForSeed
} from "@driped/proof";
import { unzipSync } from "fflate";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { buildAuditBundle } from "../src/export.js";
import { createLog, createTenant, getEvent, getLog, updateEventStatus } from "../src/data.js";
import { storeHostedEvent } from "../src/events.js";
import { auditEntry } from "../src/queue.js";
import type { Env, ProofCoreClient } from "../src/types.js";

const now = 1_700_000_000_000;
const seed = new Uint8Array(32).fill(3);

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("Audit export builder", () => {
  it("writes verifiable event and receipt chunks with complete consistency metadata", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-export-1234";
    const eventId = crypto.randomUUID();
    const origin = `proof.driped.in/audit/${logId}`;
    const verifierKey = verifierKeyForSeed(origin, seed);
    const baseEnv = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(8)),
      INGEST: { send: vi.fn(async () => undefined) }
    }) as Env;
    await createTenant(
      tenantId,
      "export-tenant",
      "Export",
      "owner",
      "export-tenant-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Export", "hosted", 400, now, env.DB);
    const log = await getLog(tenantId, logId, env.DB);
    if (log === null) throw new Error("missing test log");
    await storeHostedEvent(
      baseEnv,
      log,
      {
        id: eventId,
        actor: "application",
        action: "record.read",
        resource: "/records/1",
        ts: now
      },
      now
    );
    await updateEventStatus(tenantId, logId, eventId, "integrated", 0, env.DB);
    const event = await getEvent(tenantId, logId, eventId, env.DB);
    if (event === null) throw new Error("missing test event");
    const entry = auditEntry(event.commitment, event.eventTs);
    const checkpoint = signNote(
      formatCheckpoint({ origin, size: 1n, root: leafHash(entry), extensions: [] }),
      origin,
      seed
    );
    const receipt = {
      v: 1 as const,
      origin,
      index: 0,
      entry: encodeBase64(entry),
      checkpoint,
      proof: []
    };
    const proof: ProofCoreClient = {
      append: async () => [receipt],
      receipt: async () => receipt,
      verifierKey: async () => verifierKey,
      consistency: async () => ({ checkpoint, proof: [] }),
      signReadUrl: async () => ""
    };
    const testEnv = Object.assign(Object.create(baseEnv), { PROOF: proof }) as Env;

    const bundle = await buildAuditBundle(testEnv, log);
    const files = unzipSync(bundle);
    const eventChunk = JSON.parse(
      new TextDecoder().decode(files["events/000000.json"])
    ) as unknown[];
    const receiptChunk = JSON.parse(
      new TextDecoder().decode(files["receipts/000000.json"])
    ) as Array<{ entry: string; checkpoint: string }>;
    const consistency = JSON.parse(new TextDecoder().decode(files["consistency.json"])) as {
      checkpoint: string;
      paths: Array<{ size: number; root: string }>;
    };
    const manifest = JSON.parse(new TextDecoder().decode(files["manifest.json"])) as {
      files: Record<string, string>;
    };
    const eventBytes = files["events/000000.json"];
    if (eventBytes === undefined) throw new Error("missing event chunk");

    expect(eventChunk).toHaveLength(1);
    expect(receiptChunk).toHaveLength(1);
    expect(receiptChunk[0]).toMatchObject({ entry: encodeBase64(entry), checkpoint });
    expect(consistency).toMatchObject({ checkpoint, paths: [{ size: 1 }] });
    expect(consistency.paths[0]?.root).toBe(encodeBase64(leafHash(entry)));
    expect(
      verifyReceipt(receiptChunk[0], [verifierKey], {
        expectedOrigin: origin,
        expectedCommitment: event.commitment
      }).ok
    ).toBe(true);
    const latest = parseCheckpoint(consistency.checkpoint);
    const path = consistency.paths[0];
    if (path === undefined) throw new Error("missing consistency path");
    expect(
      verifyConsistency(
        BigInt(path.size),
        latest.size,
        decodeBase64(path.root),
        latest.root,
        path.proof.map(decodeBase64)
      )
    ).toBe(true);
    expect(manifest.files["events/000000.json"]).toBe(
      encodeHex(new Uint8Array(await crypto.subtle.digest("SHA-256", eventBytes)))
    );
  });
});
