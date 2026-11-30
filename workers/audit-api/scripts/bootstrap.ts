import { closeSync, fsyncSync, openSync, unlinkSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createBootstrapPlan } from "../src/bootstrap.js";
import { isValidApiKeyScopes } from "../src/provisioning.js";

interface Options {
  ownerUserId: string;
  tenantName: string;
  logName: string;
  keyLabel: string;
  scopes: string[];
  keyOut: string;
}

function parseArgs(args: string[]): Options {
  const values = new Map<string, string>();
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index];
    if (
      flag === undefined ||
      !["--tenant", "--tenant-name", "--log", "--name", "--scopes", "--key-out"].includes(flag)
    ) {
      throw new Error(`Unknown option ${flag ?? ""}`.trim());
    }
    const value = args[index + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`Missing value for ${flag}`);
    if (values.has(flag)) throw new Error(`Duplicate option ${flag}`);
    values.set(flag, value);
    index += 1;
  }

  const required = ["--tenant", "--tenant-name", "--log", "--name", "--scopes", "--key-out"];
  for (const flag of required) {
    if (!values.has(flag)) throw new Error(`Missing required option ${flag}`);
  }
  const ownerUserId = values.get("--tenant")!;
  const tenantName = values.get("--tenant-name")!;
  const logName = values.get("--log")!;
  const keyLabel = values.get("--name")!;
  const scopes = values
    .get("--scopes")!
    .split(",")
    .map((scope) => scope.trim());
  if (ownerUserId.length === 0) throw new Error("--tenant must not be empty");
  if (tenantName.length === 0 || tenantName.length > 200) {
    throw new Error("--tenant-name must contain 1 to 200 characters");
  }
  if (logName.length === 0 || logName.length > 200) {
    throw new Error("--log must contain 1 to 200 characters");
  }
  if (keyLabel.length === 0 || keyLabel.length > 100) {
    throw new Error("--name must contain 1 to 100 characters");
  }
  if (!isValidApiKeyScopes(scopes)) {
    throw new Error("--scopes must be unique supported scopes separated by commas");
  }
  return {
    ownerUserId,
    tenantName,
    logName,
    keyLabel,
    scopes: [...scopes],
    keyOut: values.get("--key-out")!
  };
}

function writeKeyFile(path: string, key: string): void {
  const filePath = resolve(path);
  const descriptor = openSync(filePath, "wx", 0o600);
  try {
    writeFileSync(descriptor, `${key}\n`, { encoding: "utf8" });
    fsyncSync(descriptor);
  } catch (error) {
    closeSync(descriptor);
    unlinkSync(filePath);
    throw error;
  }
  closeSync(descriptor);
}

function main(): void {
  try {
    const options = parseArgs(process.argv.slice(2));
    const plan = createBootstrapPlan(options);
    writeKeyFile(options.keyOut, plan.key);
    process.stdout.write(`${plan.sql}\n`);
  } catch (error) {
    process.stderr.write(
      `${error instanceof Error ? error.message : "Audit bootstrap failed"}\n`
    );
    process.exitCode = 1;
  }
}

main();
