# Driped Rights API

Cloudflare Worker for the Rights request tracker. Apply the D1 migration before
deployment. Configure `FIREBASE_PROJECT_ID` and `ALLOWED_ORIGINS` as Wrangler
vars; the default browser origins are `https://driped.in` and
`https://www.driped.in`.

Required secrets are provisioned outside the repository:

- Firebase Secure Token JWKS is fetched from Google's published endpoint.
- `ADMIN_SECRET` protects directory review updates.
- `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, and `VAPID_SUBJECT` configure Web
  Push. The private-key secret is a base64url-encoded PKCS#8 P-256 key; the
  public key is the base64url-encoded uncompressed P-256 point.

Never put secrets in `wrangler.toml`, D1, the directory seed, or logs. The
included directory seed is empty. Directory entries must be sourced from public
company material, reviewed by a person, and explicitly marked verified before
they appear in the public export.

The API caps streamed JSON bodies at 32 KiB, requires exact request keys, and
uses user-scoped data-layer functions for private D1 records. It stores message
commitments and Proof Core receipts, never message bodies or salts. Deleting a
user removes private requests and subscriptions; published log hashes remain
part of the transparency log.

## Routes and limits

- `GET /v1/directory/export` returns verified entries and is cached for one hour.
- `POST /v1/directory/lookup` supports exact and parent-domain matches;
  `includeUnverified` is opt-in.
- `POST /v1/directory/flags` accepts one flag per user and entry per 24 hours.
  Three distinct users mark an entry `needs_recheck`.
- `POST /v1/admin/directory` requires `x-admin-secret`; it returns 404 when
  `ADMIN_SECRET` is unset.
- `POST /v1/requests`, `GET /v1/requests`, and
  `GET /v1/requests/:id` manage per-user requests.
- `POST /v1/requests/:id/events` publishes commitment-only events to
  `proof.driped.in/rights`; there is no bulk endpoint.
- `DELETE /v1/requests/:id` and `DELETE /v1/me` erase private records.
- `POST` and `DELETE /v1/push/subscriptions` manage HTTPS push endpoints on the
  configured provider allowlist. `GET /v1/log/key` returns the pinned log key.

The rate limiter allows 60 writes and 300 reads per user per minute, plus 120
unauthenticated requests per IP per minute. Directory lookup bodies are never
logged. The crawler identifies itself as
`DripedRightsCandidateCrawler/0.1 (+https://driped.in/)` and makes at most one
request per second.

```sh
pnpm --filter @driped/rights-api-worker build
pnpm --filter @driped/rights-api-worker typecheck
pnpm --filter @driped/rights-api-worker test
pnpm --filter @driped/rights-api-worker exec wrangler d1 migrations apply driped-rights --local
pnpm --filter @driped/rights-api-worker exec wrangler deploy --dry-run
```

`scripts/crawl-directory.ts` produces unverified candidates only. It respects
robots.txt, throttles requests, and never writes candidates directly into D1.
An optional Workers AI token can classify the public-page candidate text; all
results still require human review.
