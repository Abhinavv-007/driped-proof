import { applyD1Migrations, env } from "cloudflare:test";
import { beforeAll } from "vitest";
import schema from "../migrations/0001_init.sql?raw";

beforeAll(async () => {
  await applyD1Migrations(env.DB, [
    {
      name: "0001_init.sql",
      queries: schema
        .split(";")
        .map((statement) => statement.trim())
        .filter(Boolean)
    }
  ]);
});
