import { spawnSync } from "node:child_process";
import process from "node:process";

const result = spawnSync("go", ["version"], { encoding: "utf8" });
if (result.error !== undefined || result.status !== 0) {
  process.stderr.write(
    "Go is required for pnpm test:diff. Install Go or add its binary directory to PATH.\n"
  );
  if (result.error !== undefined) process.stderr.write(`${result.error.message}\n`);
  else if (result.stderr !== null) process.stderr.write(result.stderr);
  process.exit(127);
}
