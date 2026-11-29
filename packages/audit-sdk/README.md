# @driped/audit

Buffered TypeScript SDK for Driped Audit, compatible with Node 20+, Workers,
and Bun.

```ts
import { DripedAudit } from "@driped/audit";

const audit = new DripedAudit({
  apiKey: process.env.DRIPED_AUDIT_KEY!,
  log: "acme-01234567",
  mode: "hosted",
  source: "billing-worker"
});

const record = audit.log({
  actor: "billing-worker",
  action: "invoice.read",
  resource: "invoice/123",
  ts: Date.now()
});
const receipt = await record.final();
await audit.close();
```

The client flushes batches of at most 100 events or after one second, retries
transient failures up to six times with exponential backoff and full jitter,
and verifies final receipts against the API's log key. Commit mode computes
the local commitment and calls `onCommit` with the event and salt before
sending commitment metadata.
