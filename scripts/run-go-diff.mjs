import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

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
  console.error(result.error.message);
  process.exitCode = 1;
} else {
  process.exitCode = result.status ?? 1;
}
