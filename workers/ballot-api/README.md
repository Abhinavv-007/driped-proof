# ballot-api

The ballot API publishes an election ceremony and ballots to the Proof Core
transparency log. It uses `@driped/ballot-crypto` for manifest, trustee,
ballot, and decryption validation, and `@driped/proof` for canonical entries
and Proof Core receipts.

## Routes

All endpoints return JSON. `POST` requests require `Content-Type:
application/json`, an exact request-body schema, and a body no larger than
64 KiB.

| Method and path                                      | Purpose                                                                           |
| ---------------------------------------------------- | --------------------------------------------------------------------------------- |
| `POST /v1/elections`                                 | Create an election from `{ "manifest": ... }`.                                    |
| `GET /v1/elections/:id`                              | Read the manifest, status, counts, latest checkpoint, origin, and verifier key.   |
| `GET /v1/elections/:id/board?from=&limit=`           | Read ordered public entries (`limit` is at most 200).                             |
| `GET /v1/elections/:id/export`                       | Export the complete §10 election bundle.                                          |
| `GET /v1/elections/:id/ballots/:tracker`             | Look up a cast receipt by tracker.                                                |
| `GET /v1/elections/:id/credentials/:credential/last` | Read the credential’s latest tracker digest (empty string before its first cast). |
| `GET /v1/elections/:id/aggregates`                   | After close, return ordered `{q,o,A,B}` aggregate elements in hex.                |
| `POST /v1/elections/:id/trustee-commit`              | Publish one verified trustee commitment.                                          |
| `POST /v1/elections/:id/trustee-shares`              | Publish a structurally checked encrypted-share set. The server cannot decrypt it. |
| `POST /v1/elections/:id/credentials`                 | Publish ordered credential chunks.                                                |
| `POST /v1/elections/:id/open`                        | Open the election after the ceremony and credentials are complete.                |
| `POST /v1/elections/:id/cast`                        | Accept a public ballot or correctly chained revote.                               |
| `POST /v1/elections/:id/close`                       | Close at the manifest deadline, or with organizer `force: true` after opening.    |
| `POST /v1/elections/:id/partial-decrypt`             | Publish one verified trustee partial; the result is appended at threshold.        |

For example, the trustee and organizer routes use
`Authorization: Bearer <token>`. Creation returns the organizer token, one
token per trustee, and the credential-upload token exactly once. If the
manifest append is unavailable, creation returns `202` with those tokens and
`logPending: true`; the election ID is reserved, subsequent creation attempts
return `409 id_taken`, and `GET /v1/elections/:id` retries reconciliation and
reports whether the manifest is still pending. Only SHA-256 token hashes are
stored. Missing and incorrect tokens both return the same 401 error.

Ballots are checked against the joint election key and published credentials.
The API checks the signed `prev` chain within the room, rejects stale replays
and duplicate trackers, and returns the original receipt for a byte-identical
recast. Cast limits are 30 per credential and 120 per client IP per minute.
Closing waits for in-flight casts before appending the close entry.

## Security and configuration

- `ALLOWED_ORIGINS` is a comma-separated origin allowlist and defaults to
  `https://abhnv.in/glass-ballot`. CORS responses never enable credentials.
- `TURNSTILE_SECRET` is optional. When configured, creation requires the
  exact JSON key `cf-turnstile-response` alongside `manifest`; the response is
  sent to Cloudflare Siteverify before the room is created.
- `PUBLIC_BASE` identifies the public ballot site.
- Security headers are applied to success and error responses. Request and
  response bodies are not logged.
- The room uses the SQLite-backed `ROOMS` Durable Object. `PROOF` must bind to
  the Proof Core Worker’s `ProofCore` entrypoint.

## Local development and deployment

Run the worker from the repository root:

```sh
pnpm --filter @driped/proof build
pnpm --filter @driped/ballot-crypto build
pnpm --filter @driped/proof-core-worker build
pnpm --filter @driped/ballot-api-worker dev
```

The committed `wrangler.toml` intentionally contains a placeholder account ID
and a placeholder Proof Core service name; it contains no secrets. Replace
deployment identifiers with the real account, Proof Core service, and
environment configuration. Configure `TURNSTILE_SECRET` with
`wrangler secret put TURNSTILE_SECRET`, not in the TOML file.

Tests use the Miniflare-supported compatibility date `2026-08-22`; production
uses `2026-11-01`. The Miniflare suite starts Proof Core as an auxiliary Worker
and runs the exported election through both TypeScript verification and the
Python verifier CLI.
