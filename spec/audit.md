# Driped Audit v1

## Log and key identifiers

An Audit log is addressed as `proof.driped.in/audit/<logId>`. A `logId` matches
`^[a-z0-9][a-z0-9-]{7,62}$`. User logs are generated as
`<tenantSlug>-<8 lowercase Crockford-base32 characters>`; each tenant also has
a `<tenantSlug>-console` hosted log. API keys are shown once and have the form
`drp_live_<26 Crockford characters>_<6 checksum characters>` or
`drp_test_...`. The checksum is the first six Crockford-base32 characters of
SHA-256 over the prefix and 26-character body. Only SHA-256(key) is stored.

Scopes are a subset of `append`, `read`, `export`, and `admin`. Tenant and log
identity are derived from the key. A path log mismatch returns 404.

## Events and commitments

A request contains one event or `{ "events": [ ... ] }` with 1–1000 events;
the whole JSON request is limited to 1 MiB. Event IDs are optional UUIDv4 values.
If omitted, the server assigns one. Reuse of an ID with different content is a
409 conflict.

Hosted event shape:

```json
{
  "actor": "service",
  "action": "read",
  "resource": "record/123",
  "ts": 1700000000000,
  "subject": "optional-subject",
  "source": "optional-source",
  "seq": 42,
  "meta": { "requestId": "r-1" }
}
```

`actor` is at most 256 characters, `action` 128, `resource` 512, `subject`
256, `source` 64; `ts` and `seq` are nonnegative safe integers. `meta` is an
object whose JCS encoding is at most 8 KiB. For hosted events, the server
generates a 32-byte random salt and commits to:

```
c = SHA-256(salt ‖ JCS(event))
```

The Proof entry is `{v:1,kind:"audit.event",t:floor(ts/1000),c}`. Hosted
payload `{event,salt}` is encrypted with AES-256-GCM. Each log/subject has an
independent DEK; absent subjects use the log-default DEK. DEKs are wrapped
using AES-KW under an HKDF-SHA256 key derived from the 32-byte
`AUDIT_MASTER_KEY`. Event encryption uses AAD `logId ‖ eventId`. The salt is
stored as lowercase hex in payloads and exports.

Commit-only submissions contain `{id?,c,t,source?,seq?}`. `c` is a lowercase
64-character SHA-256 hex string; `t` is a nonnegative Unix-millisecond integer.
The service stores no actor, resource, subject, or event payload.

## Ingestion and privacy

Accepted events are durably queued and return HTTP 202. Queue ingestion appends
Proof entries and validates returned inclusion receipts before marking events
integrated. The five-minute scheduled task requeues pending work, removes
expired hosted payloads and metadata, executes due subject erasures, and
cleans expired rate-limit windows.

Retention defaults to 400 days and is configurable from 365 through 3650 days.
Subject erasure destroys the subject DEK at
`max(now, newest event timestamp + retention)`. Proof entries remain verifiable
after payload deletion or key destruction.

## Search, export, and alerts

Hosted logs support actor/action/resource/time search and source sequence and
heartbeat summaries. Commit-only logs do not support content search. Receipt
lookup returns 202 while an event is pending. Exports are ZIP files with
`manifest.json`, `events/`, `receipts/`, `consistency.json`, and `VERIFY.md`.
Each numbered event/receipt file contains an array of at most 1,000 matching
records, allowing exports up to 100,000 events without exceeding ZIP's
single-disk entry limit. The manifest hashes every other file. A hosted export
contains each event and salt unless the payload has expired or been erased; an
erased record retains the event ID, commitment, and timestamp. Every receipt
is checked against the log key, and consistency paths connect receipt
checkpoints to the latest signed checkpoint.

Threshold alerts use a per-alert encrypted 32-byte secret and fire at most
once per alert/window. The signature input is `<unix-seconds>.<body>`; the
`x-driped-signature` header is `t=<seconds>,v1=<hex-HMAC-SHA256>`. Webhook
requests use HTTPS, reject local/IP-literal destinations, do not follow
redirects, and have a short timeout.

## API and limits

`POST /v1/logs/{logId}/events` requires `append`; append traffic is limited to
600 requests/minute per API key. Search, source, receipt, and verifier-key reads
require `read`; export endpoints require `export`; subject erasure requires
`admin`. Console access uses Firebase identity and tenant membership roles.
Owners and admins can mutate logs, keys, memberships, and alerts; auditors can
read and export. Cross-tenant or cross-log access returns 404. Console actions
are themselves recorded in the tenant console log.

## Vectors and verification

`spec/vectors/audit-hosted.zip` and `audit-commit-only.zip` are valid exports.
The corresponding `*-tampered.zip` vectors must fail verification. Verify
with:

```sh
driped-verify audit spec/vectors/audit-hosted.zip --log-key <vkey>
python -m driped_verify audit spec/vectors/audit-hosted.zip --log-key <vkey>
```
