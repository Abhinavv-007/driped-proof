import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";
import { verifyAuditBundleBytes } from "../src/audit-bundle.js";

const vectors = fileURLToPath(new URL("../../../spec/vectors/", import.meta.url));

describe("Audit bundle command", () => {
  it("verifies hosted and commit exports and rejects every tampered variant", async () => {
    const values = JSON.parse(await readFile(`${vectors}/audit-vectors.json`, "utf8")) as {
      logKey: string;
    };
    expect(await runCli(["audit", `${vectors}/audit-hosted.zip`, "--log-key", values.logKey])).toBe(
      0
    );
    expect(
      await runCli(["audit", `${vectors}/audit-hosted-float.zip`, "--log-key", values.logKey])
    ).toBe(0);
    expect(
      verifyAuditBundleBytes(
        new Uint8Array(await readFile(`${vectors}/audit-hosted-erased.zip`)),
        values.logKey
      ).erasedEventCount
    ).toBe(1);
    expect(
      await runCli(["audit", `${vectors}/audit-commit-only.zip`, "--log-key", values.logKey])
    ).toBe(0);
    expect(
      await runCli(["audit", `${vectors}/audit-export-snapshot.zip`, "--log-key", values.logKey])
    ).toBe(0);
    expect(
      await runCli(["audit", `${vectors}/audit-1000-commit-only.zip`, "--log-key", values.logKey])
    ).toBe(0);
    for (const filename of [
      "audit-hosted-tampered-event.zip",
      "audit-hosted-tampered-dropped-event.zip",
      "audit-hosted-tampered-entry.zip",
      "audit-hosted-tampered-dropped-entry.zip",
      "audit-hosted-tampered-root.zip"
    ]) {
      expect(await runCli(["audit", `${vectors}/${filename}`, "--log-key", values.logKey])).toBe(1);
    }
  });
});
