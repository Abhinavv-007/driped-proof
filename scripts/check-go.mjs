import { spawnSync } from "node:child_process";

const result = spawnSync("go", ["version"], { encoding: "utf8" });
if (result.error !== undefined || result.status !== 0) {
  console.error(
    "Go is required for pnpm test:diff. Install Go or add its binary directory to PATH."
  );
  if (result.error !== undefined) console.error(result.error.message);
  else if (result.stderr !== null) process.stderr.write(result.stderr);
  process.exit(127);
}
