import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

const vectors = fileURLToPath(new URL("../../../spec/vectors/", import.meta.url));

describe("Audit bundle command", () => {
  it("verifies hosted and commit exports and rejects both tampered variants", async () => {
    const values = JSON.parse(await readFile(`${vectors}/audit-vectors.json`, "utf8")) as {
      logKey: string;
    };
    expect(await runCli(["audit", `${vectors}/audit-hosted.zip`, "--log-key", values.logKey])).toBe(
      0
    );
    expect(
      await runCli(["audit", `${vectors}/audit-commit-only.zip`, "--log-key", values.logKey])
    ).toBe(0);
    expect(
      await runCli(["audit", `${vectors}/audit-hosted-tampered.zip`, "--log-key", values.logKey])
    ).toBe(1);
    expect(
      await runCli(["audit", `${vectors}/audit-commit-tampered.zip`, "--log-key", values.logKey])
    ).toBe(1);
  });
});
