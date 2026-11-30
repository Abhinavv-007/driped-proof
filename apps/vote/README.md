# Glass Ballot

Private ballots, public proofs. This is the browser app for creating and verifying elections
served by `workers/ballot-api`.

## Development

```sh
pnpm --filter @driped/vote dev
pnpm --filter @driped/vote test
pnpm --filter @driped/vote build
pnpm --filter @driped/vote test:e2e
```

Build the Portfolio subpath bundle with
`pnpm --filter @driped/vote build:abhnv`; copy its `dist/` contents to
`static/glass-ballot/`. That build emits a `/glass-ballot/` asset base, scoped
security headers, and a Pages SPA fallback for deep links.

The app uses `VITE_BALLOT_API` (default `https://ballot-api.abhnv.in`),
`VITE_PUBLIC_BASE` (default `https://abhnv.in/glass-ballot`), and optional
`VITE_PINNED_LOG_KEYS` (a JSON map from checkpoint origin to verifier key). A pinned-key
mismatch blocks election actions. The verifier key advertised by the API is always shown for
out-of-band comparison.

All ballot cryptography runs in `src/crypto/worker.ts` through a typed message RPC client.
Credentials, trustee tokens, and trustee secrets are never written to local storage. The
organizer kit is kept in memory, trustee access tokens in tab-scoped session storage, and voter
credentials only in the current page session. Theme preference is the only local-storage value.

The `clientBundleHash` is a deterministic SHA-256 fingerprint of sorted application source files
and the Vite entry metadata. The ballot protocol requires a stable client hash but does not
specify whether that value is the source tree or generated asset bytes; source fingerprinting
avoids a self-referential bundle hash.

`public/_headers` is finalized during build so its `connect-src` origin follows
`VITE_BALLOT_API`. The Playwright suite stores review screenshots in `e2e/screenshots/`, which
is intentionally gitignored.
