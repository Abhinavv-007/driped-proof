# proof-core

Cloudflare Worker that sequences Driped Proof logs, writes C2SP tiles to R2,
serves checkpoints and proofs, and anchors each changed log checkpoint in the
root log.

## Runtime surface

The `ProofCore` WorkerEntrypoint exposes `append`, `appendAsync`, `receipt`,
`consistency`, `signReadUrl`, `verifierKey`, and tenant-scoped `alerts(origin)`
RPC methods. There is no public
HTTP write endpoint. `append` validates canonical entries and waits for
integration; `appendAsync` returns deterministic pending IDs (the entry leaf
hashes) after queuing. Identical entries are deduplicated.

Public reads are `GET`/`HEAD /healthz`, `/logs`, `/alerts`,
`/<origin-path>/checkpoint`, and `/<origin-path>/tile/...`. Rights, root, and
ballot origins are public; audit origins are private. A private read requires
`exp` and `sig` query parameters. The HMAC signature is bound to
`origin|origin-path|exp`, so the same unexpired token can be reused for
checkpoints, tiles, and entry bundles under that private origin. The verifier
CLI accepts this query suffix on `--base` and appends it to every fetch.

The one-minute scheduled handler monitors consistency, appends
`root.checkpoint` entries for changed logs, and collects witness
cosignatures. `wrangler.toml` configures it with the `* * * * *` cron trigger.
Sequencer alarms write immutable tiles before committing SQLite
state; a crash before the transaction replays the batch deterministically.
Checkpoints are published only after the transaction.

## Local development

Copy `.dev.vars.example` to `.dev.vars` and use only the documented fake
development values. Then run:

```sh
pnpm install
pnpm --filter @driped/proof-core-worker build
pnpm --filter @driped/proof-core-worker test
pnpm --filter @driped/proof-core-worker typecheck
pnpm --filter @driped/proof-core-worker dev
```

`wrangler.toml` intentionally keeps the required production
`compatibility_date = "2026-11-01"`. The installed Miniflare/workerd runtime
supports only through `2026-08-22`, so `vitest.config.ts` overrides the date for
tests only; do not copy that test date into production configuration.

## Deployment

Replace the account and R2 bucket placeholders in `wrangler.toml`, then create
the buckets:

```sh
npx wrangler r2 bucket create driped-proof-tiles-replace-me
npx wrangler r2 bucket create driped-proof-tiles-preview-replace-me
npx wrangler secret put LOG_MASTER_SEED
npx wrangler secret put ROOT_SEED
npx wrangler secret put READ_TOKEN_KEY
npx wrangler deploy
```

All three secrets are 32-byte values encoded as 64 hexadecimal characters;
generate them in the deployment secret manager, not in this repository. Set
`WITNESSES` to JSON containing each witness's distinct `name`, HTTPS `url`,
and type-`0x04` `vkey`; set `WITNESS_THRESHOLD=2` for the launch 2-of-3 policy.
Configure the custom domain `proof.driped.in` after deploying.

`PUBLIC_BASE`, `WITNESSES`, and `WITNESS_THRESHOLD` are non-secret vars. Use
`wrangler secret put` for seeds and the read-token key; never place production
secrets in Wrangler vars or commit them.
