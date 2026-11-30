# Worker deployment reference

Configuration below is read from each worker's `wrangler.toml`, environment
types, migration files, and runtime code. Replace committed account, service,
database, and bucket placeholders in the Cloudflare environment before deploy.
Never commit production seeds or credentials.

## Deployment order

Audit API binds to Proof Core, and Proof Core binds back to Audit API's named
`AuditEntrypoint` RPC. Keep both target Workers present during routine deploys.
For a fresh account, Wrangler's remote behavior for a missing service-binding
target has not been established: this handoff does not deploy a throwaway
Worker, and `wrangler deploy --dry-run` cannot validate remote target existence.
If Cloudflare rejects a missing target, bootstrap Proof Core without `AUDIT`,
deploy Audit API, then deploy the full Proof Core config. No bootstrap
environment is configured until that remote probe is authorized and run.

The public service hosts are `proof.abhnv.in`, `witness-1.abhnv.in` through
`witness-3.abhnv.in`, `ballot-api.abhnv.in`, `rights-api.abhnv.in`, and
`audit-api.abhnv.in`. New log origins use `proof.abhnv.in/<kind>/<id>`; the
root and Rights origins are `proof.abhnv.in/root` and
`proof.abhnv.in/rights`. Registry startup removes rows for other hosts but
preserves its separate R2-budget state.

## Proof Core

`workers/proof-core/wrangler.toml`

- Bindings: R2 `TILES`; Durable Objects `SEQUENCER` and `REGISTRY` (migration
  `v1`); service `AUDIT` to `driped-audit-api`'s `AuditEntrypoint`.
- Service role: other workers bind `PROOF` to the `ProofCore` entrypoint.
- Vars: `PUBLIC_BASE`, `WITNESSES` (JSON array of witness name, HTTPS URL, and
  type-`0x04` verifier key), `WITNESS_THRESHOLD` (set to `2` for 2-of-3), and
  `ENVIRONMENT`.
- Set `CF_ACCOUNT_ID` and provision `CF_ANALYTICS_TOKEN` as a secret.
- Secrets: `LOG_MASTER_SEED`, `ROOT_SEED`, and `READ_TOKEN_KEY`, each 32 bytes
  encoded as 64 hex characters. Provision with the existing commands:

  ```sh
  npx wrangler secret put LOG_MASTER_SEED
  npx wrangler secret put ROOT_SEED
  npx wrangler secret put READ_TOKEN_KEY
  ```

  The worker derives origin-specific signing keys from these seeds using the
  HKDF implementation in `workers/proof-core/src/keys.ts`. Generate secret
  material in the deployment secret manager; this repository has no
  production key-generation command.

### Free-tier R2 guard

Proof Core refreshes Cloudflare account-wide R2 usage on its scheduled run and
fails closed when usage is unavailable or older than 15 minutes. Writes freeze
at 9,500,000,000 storage bytes or 900,000 Class A operations in the UTC calendar
month; reads freeze at 9,000,000 Class B operations. Cloudflare's free-tier
allowances are 10 GB-month, 1,000,000 Class A operations, and 10,000,000 Class B
operations. Deletes remain available. Optional `R2_MAX_STORAGE_BYTES`,
`R2_MAX_CLASS_A`, and `R2_MAX_CLASS_B` vars can lower, but never raise, these
limits.

Install the analytics token with:

```sh
wrangler secret put CF_ANALYTICS_TOKEN
```

## Witness

`workers/witness/wrangler.toml`

- Bindings: Durable Object `STORE` (migration `v1`); no D1, service binding,
  or cron.
- Vars: `LOGS` (JSON array of allowed log origins and type-`0x01` verifier
  keys) and `WITNESS_NAME`.
- Secret: `WITNESS_SEED`, a 32-byte Ed25519 seed encoded as 64 hex characters:
  `npx wrangler secret put WITNESS_SEED`.
- Node runner: build with
  `pnpm --filter @driped/witness-worker build`, then run
  `node workers/witness/dist/node-bin.js` on Node 22. Configure `LOGS`,
  `WITNESS_NAME`, `WITNESS_SEED`, and a persistent `WITNESS_STATE_FILE` in the
  process environment. See `workers/witness/README.md`; put the runner behind
  an HTTPS reverse proxy.

## Ballot API

`workers/ballot-api/wrangler.toml`

- Bindings: Durable Object `ROOMS` (migration `v1`) and service `PROOF`
  targeting Proof Core's `ProofCore` entrypoint. No D1 or cron.
- Vars: `ALLOWED_ORIGINS`, `PUBLIC_BASE`, and `ENVIRONMENT`.
- Optional secret: `TURNSTILE_SECRET`, provisioned with
  `npx wrangler secret put TURNSTILE_SECRET`.
- No migrations or scheduled triggers are configured.

## Rights API

`workers/rights-api/wrangler.toml`

- Bindings: D1 `DB` (`driped-rights`), service `PROOF`, Durable Object
  namespace `LIMITS` (migration `v1`), and Workflow `DEADLINES`.
- D1 migrations: `0001_init.sql`, then `0002_received_at.sql`. Apply before
  deployment against the remote database with
  `pnpm --filter @driped/rights-api-worker exec wrangler d1 migrations apply driped-rights --remote`.
- Vars: `FIREBASE_PROJECT_ID`, `ALLOWED_ORIGINS`, and `ENVIRONMENT`.
- Secrets: `ADMIN_SECRET` and `VAPID_PRIVATE_KEY`. Configure
  `VAPID_PUBLIC_KEY` and `VAPID_SUBJECT` as vars; push delivery is disabled
  unless all VAPID values are present. Firebase public-key metadata is fetched
  from Google's published JWKS endpoint.
- No cron trigger is configured. `DEADLINES` runs request deadline workflows.

## Audit API

`workers/audit-api/wrangler.toml`

- Bindings: D1 `DB` (`driped-audit`), R2 `EVENTS`, service `PROOF`, named
  `AuditEntrypoint` RPC, queue producers `INGEST` and `AUDIT_EXPORT`, and
  consumers for `audit-ingest`, `audit-ingest-dlq`, `audit-export`, and
  `audit-export-dlq`.
- D1 migrations: `0001_init.sql`, `0002_commit_event_idempotency.sql`,
  `0003_dek_generations.sql`, `0004_destroyed_dek_generation.sql`,
  `0005_audit_export_error_code.sql`, `0006_alert_fires.sql`,
  `0007_audit_export_updated_at.sql`, and `0008_deferred_event_payload.sql`.
  Apply with
  `pnpm --filter @driped/audit-api-worker exec wrangler d1 migrations apply driped-audit --remote`.
- Vars: `FIREBASE_PROJECT_ID` and `ALLOWED_ORIGINS`.
- Secrets: `AUDIT_MASTER_KEY` (32-byte base64 key) and
  `WEBHOOK_SIGNING_SALT`. Firebase signing keys are fetched from Google's
  published JWKS endpoint.
- No cron trigger. `AuditEntrypoint.runScheduled(scheduledTime)` is called by
  Proof Core at five-minute boundaries, before Proof Core's R2-frozen early
  return. Audit checks `env.PROOF.r2Budget()` itself before budget-gated work.
- Each Audit scheduled tick caps D1 statements at 40. It bounds cleanup batches
  and drains expired hosted events in small chunks after maintenance, leaving
  D1 headroom for later maintenance and continuing remaining work on later ticks.

### Bootstrap without the console

Use the Firebase UID of the tenant owner as `--tenant`; `--tenant-name` names
the tenant, `--log` names the hosted log, and `--name` labels the API key.
`--scopes` is a comma-separated list. The bootstrap uses the same source helpers,
IDs, defaults, hashes, and D1 row builders as the console routes. It writes the
plaintext key only to a new mode-600 file and prints the D1 SQL to stdout:

```sh
umask 077
pnpm --filter @driped/audit-api-worker bootstrap -- \
  --tenant "$AUDIT_OWNER_UID" \
  --tenant-name "driped-web" \
  --log "driped-web" \
  --name "driped-web" \
  --scopes "append,read" \
  --key-out "/home/ubuntu/cf-backups/driped-web-audit-api.key" \
  > "/home/ubuntu/cf-backups/driped-web-audit-bootstrap.sql"
pnpm --filter @driped/audit-api-worker exec wrangler d1 execute driped-audit \
  --remote --file "/home/ubuntu/cf-backups/driped-web-audit-bootstrap.sql"
```

The SQL contains the tenant, owner membership, console log, hosted application
log (400-day retention, live mode), and API-key hash rows. It does not contain
the plaintext key or publish the separate encrypted console-action events
normally emitted through the Audit event pipeline. Repeat with the app's key
label and scopes (`clex` and `modih` use `append`; `driped-web` uses `append,read`).
