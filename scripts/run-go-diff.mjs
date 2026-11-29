import { spawnSync } from "node:child_process";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";

const result = spawnSync(
  "go",
  [
    "run",
    ".",
    "-count=10000",
    "-out",
    "../vectors/differential.json",
    "-verify-ts",
    "../vectors/ts-cosignature.json"
  ],
  {
    cwd: fileURLToPath(new URL("../spec/gen/", import.meta.url)),
    stdio: "inherit"
  }
);

if (result.error !== undefined) {
  process.stderr.write(`${result.error.message}\n`);
  process.exitCode = 1;
} else {
  process.exitCode = result.status ?? 1;
}
