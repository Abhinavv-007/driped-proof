# witness

Standalone tlog-witness-compatible Worker and Node runner. It accepts only
`POST /add-checkpoint` with absent or `text/plain` content type, verifies the
configured log's signed checkpoint and consistency proof, and returns an
Ed25519 `cosignature/v1` line. `GET /` returns its verifier key.

`WITNESS_NAME` is required and identifies this witness's verifier key and
cosignatures. Give each witness a distinct name. `LOGS` is JSON of
`[{ "origin": "...", "vkey": "..." }]`; only type-`0x01` Ed25519 log keys
are accepted. The request body is limited to 64 KiB and 64 proof hashes.
Durable Object state is scoped per origin and only advances after signature
and consistency validation.

## Local development and deployment

Copy `.dev.vars.example` to `.dev.vars` and keep its fake seed. Test and type
check with:

```sh
pnpm --filter @driped/witness-worker test
pnpm --filter @driped/witness-worker typecheck
pnpm --filter @driped/witness-worker dev
```

Replace the Cloudflare account placeholder in `wrangler.toml`. Configure
`LOGS` and `WITNESS_NAME` as Wrangler vars, then provision the secret and
deploy:

```sh
npx wrangler secret put WITNESS_SEED
npx wrangler deploy
```

`WITNESS_SEED` is a 32-byte Ed25519 seed expressed as 64 hexadecimal
characters. Store it only as a Worker secret. Publish the resulting verifier
key to the proof-core `WITNESSES` configuration. For three-witness quorum,
deploy three instances with unique names and distinct seeds.

## Node runner

The Node runner uses the same protocol handler, an in-process per-origin lock,
and file-backed JSON state written by atomic rename. Build it with
`pnpm --filter @driped/witness-worker build`; run
`node workers/witness/dist/node-bin.js` on a supported Node 22 host. Set
`LOGS`, `WITNESS_NAME`, and `WITNESS_SEED` in the process environment and
provide a persistent state-file path with `WITNESS_STATE_FILE` (defaults to
`./witness-state.json`). Put the runner behind an HTTPS reverse proxy and
protect its secret and state file as production credentials.
