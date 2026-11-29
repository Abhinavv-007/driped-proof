import { stat, readFile } from "node:fs/promises";
import { MAX_AUDIT_BUNDLE_BYTES, verifyAuditBundleBytes } from "./audit-bundle.js";

export { MAX_AUDIT_BUNDLE_BYTES, verifyAuditBundleBytes } from "./audit-bundle.js";

export async function verifyAuditBundleFile(path: string, logKey: string): Promise<void> {
  const info = await stat(path);
  if (info.size > MAX_AUDIT_BUNDLE_BYTES) throw new Error("Audit bundle exceeds the size limit");
  const bytes = new Uint8Array(await readFile(path));
  const report = verifyAuditBundleBytes(bytes, logKey);
  process.stdout.write(`${JSON.stringify({ ok: true, ...report })}\n`);
}
