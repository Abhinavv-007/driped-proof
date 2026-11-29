# @driped/rights

Browser- and Workers-compatible primitives for rights requests, correspondence
receipts, DKIM verification, and independently verifiable Board packs.

Email templates are versioned and are **pending privacy-lawyer review**. They
are communication aids, not legal advice. The package never stores a request's
message body in Proof Core; it commits to the caller-provided raw message.

```sh
pnpm --filter @driped/rights test
pnpm --filter @driped/rights build
```

## Rights API and independent verification

The Cloudflare Worker lives in `workers/rights-api`. It tracks request state,
keeps private data scoped to the authenticated Firebase subject, and appends
message commitments (not message bodies or salts) to the Rights log. Directory
contacts are shipped empty and must be sourced and reviewed before being marked
verified. Email templates are versioned communication aids and remain pending
privacy-lawyer review.

Board packs can be independently checked with:

```sh
python -m driped_verify rights board-pack.zip --log-key <pinned-verifier-key>
```

The TypeScript package exposes Board-pack construction and verification; the
Python CLI is intentionally a separate implementation.
