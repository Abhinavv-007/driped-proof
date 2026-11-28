import { readFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";

const tempDirectories: string[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(tempDirectories.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

describe("driped-verify checkpoint command", () => {
  it("verifies a signed local fixture", async () => {
    const fixturePath = fileURLToPath(new URL("../../../spec/vectors/compact.json", import.meta.url));
    const fixture = JSON.parse(await readFile(fixturePath, "utf8")) as {
      checkpoint: string;
      verifierKey: string;
    };
    const directory = await mkdtemp(join(tmpdir(), "driped-verify-"));
    tempDirectories.push(directory);
    const checkpointPath = join(directory, "checkpoint.txt");
    await writeFile(checkpointPath, fixture.checkpoint);
    const write = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    expect(await runCli(["checkpoint", checkpointPath, "--key", fixture.verifierKey])).toBe(0);
    expect(write).toHaveBeenCalledWith(expect.stringContaining("OK proof.driped.in/root size=5"));
  });

  it("returns a nonzero exit code for an invalid checkpoint", async () => {
    const errorWrite = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    expect(await runCli(["checkpoint", "missing.txt", "--key", "invalid"])).toBe(1);
    expect(errorWrite).toHaveBeenCalled();
  });
});
