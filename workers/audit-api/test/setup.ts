import { applyD1Migrations, env } from "cloudflare:test";
import { beforeAll } from "vitest";
import initialSchema from "../migrations/0001_init.sql?raw";
import commitIdempotency from "../migrations/0002_commit_event_idempotency.sql?raw";
import dekGenerations from "../migrations/0003_dek_generations.sql?raw";
import destroyedDekGeneration from "../migrations/0004_destroyed_dek_generation.sql?raw";
import exportErrorCode from "../migrations/0005_audit_export_error_code.sql?raw";
import alertFires from "../migrations/0006_alert_fires.sql?raw";
import exportUpdatedAt from "../migrations/0007_audit_export_updated_at.sql?raw";
import deferredEventPayload from "../migrations/0008_deferred_event_payload.sql?raw";

beforeAll(async () => {
  await applyD1Migrations(env.DB, [
    {
      name: "0001_init.sql",
      queries: initialSchema
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0002_commit_event_idempotency.sql",
      queries: commitIdempotency
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0003_dek_generations.sql",
      queries: dekGenerations
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0004_destroyed_dek_generation.sql",
      queries: destroyedDekGeneration
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0005_audit_export_error_code.sql",
      queries: exportErrorCode
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0006_alert_fires.sql",
      queries: alertFires
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0007_audit_export_updated_at.sql",
      queries: exportUpdatedAt
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    },
    {
      name: "0008_deferred_event_payload.sql",
      queries: deferredEventPayload
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    }
  ]);
});
