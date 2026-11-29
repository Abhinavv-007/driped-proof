import { env } from "cloudflare:test";
import { encodeBase64 } from "@driped/proof";
import { beforeEach, describe, expect, it } from "vitest";
import { deriveKek, existingEventDek } from "../src/crypto.js";
import { createLog, createTenant, createWrappedDek } from "../src/data.js";
import type { Env } from "../src/types.js";

const now = 1_700_000_000_000;

beforeEach(async () => {
  await env.DB.exec(
    "DELETE FROM alert_fires; DELETE FROM alerts; DELETE FROM audit_exports; DELETE FROM heartbeat_gaps; DELETE FROM subject_erasures; DELETE FROM wrapped_deks; DELETE FROM audit_events; DELETE FROM api_keys; DELETE FROM memberships; DELETE FROM logs; DELETE FROM tenants; DELETE FROM rate_limits; DELETE FROM ingest_dead_letters;"
  );
});

describe("Audit DEK migration compatibility", () => {
  it("reads a generation-zero DEK wrapped with the legacy context", async () => {
    const tenantId = crypto.randomUUID();
    const logId = "audit-legacy-dek-1234";
    const subjectKey = "d".repeat(64);
    const secrets = Object.assign(Object.create(env), {
      AUDIT_MASTER_KEY: encodeBase64(new Uint8Array(32).fill(13))
    }) as Env;
    await createTenant(
      tenantId,
      "legacy-dek",
      "Legacy",
      "owner",
      "legacy-dek-console",
      now,
      env.DB
    );
    await createLog(tenantId, logId, "Legacy", "hosted", 400, now, env.DB);
    const dekBytes = new Uint8Array(32).fill(29);
    const kek = await deriveKek(secrets, tenantId, `log/${logId}/subject/${subjectKey}`);
    const kekKey = await crypto.subtle.importKey("raw", kek, "AES-KW", false, ["wrapKey"]);
    const dekKey = await crypto.subtle.importKey("raw", dekBytes, { name: "AES-GCM" }, true, [
      "encrypt",
      "decrypt"
    ]);
    const wrapped = new Uint8Array(await crypto.subtle.wrapKey("raw", dekKey, kekKey, "AES-KW"));
    await createWrappedDek(tenantId, logId, subjectKey, 0, wrapped, now, env.DB);
    expect(await existingEventDek(secrets, tenantId, logId, subjectKey, 0, wrapped)).toEqual(
      dekBytes
    );
  });
});
