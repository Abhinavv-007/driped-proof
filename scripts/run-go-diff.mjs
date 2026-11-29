import { spawnSync } from "node:child_process";
import { basename } from "node:path";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";

const outputName = process.argv[2] ?? "differential.json";
if (basename(outputName) !== outputName) {
  process.stderr.write("Usage: node scripts/run-go-diff.mjs [output.json]\n");
  process.exit(2);
}

const result = spawnSync(
  "go",
  [
    "run",
    ".",
    "-count=10000",
    "-out",
    `../vectors/${outputName}`,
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
