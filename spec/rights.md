# Driped Rights protocol

This document specifies the interoperable request token, privacy-preserving
message receipts, and Board-pack archive used by `@driped/rights`.

## Request tokens

A request token has the form `DPDP-XXXX-XXXX`. It contains seven random
Crockford Base32 characters followed by one Luhn mod-32 check character. The
alphabet is `0123456789ABCDEFGHJKMNPQRSTVWXYZ`; `I`, `L`, `O`, and `U` are
excluded. Parsing is case-insensitive and returns the uppercase canonical
form. Tokens identify a user's request but are not authentication credentials.

## Message commitments and log entries

The caller retains the original message bytes and a fresh 32-byte salt. Its
commitment is:

```
c = lowercase_hex(SHA-256(salt || raw_message))
```

The raw message is not submitted to Proof Core. The rights entry is encoded
with the strict `@driped/proof` entry encoder:

```json
{ "v": 1, "kind": "rights.sent", "t": 1800000000, "c": "<64 lowercase hex>" }
```

`t` is a Unix timestamp in seconds. The only entry kinds are
`rights.sent`, `rights.reply`, `rights.grievance`, `rights.form`, and
`rights.closed`. Receipts use origin `proof.driped.in/rights`. A verifier checks
the message commitment, exact entry, signed checkpoint, origin, and inclusion
proof against a trusted Proof Core verifier key.

Reply and grievance-answer events may include `receivedAt`, the Unix-seconds
date supported by the original evidence. It must be a safe integer, no earlier
than the original send, and no later than the event's monotonic `at` timestamp.
When supplied, lateness is determined by `receivedAt`: replies after
`replyBy` are late, and grievance answers after `grievanceSentAt + 90 days` are
late. Without `receivedAt`, the state machine retains the legacy behavior based
on whether the deadline transition has already occurred. `receivedAt` is event
metadata and does not alter the transparency-log entry or commitment.

## Board-pack ZIP layout

A Board pack contains canonical-JCS `timeline.json`, original message bytes,
receipts, `VERIFY.md`, and `manifest.json`:

```
timeline.json
messages/NN-<kind>.eml
receipts/NN.json
VERIFY.md
manifest.json
```

`timeline.json` is `{ "v": 1, "request": ..., "timeline": ..., "messages":
[...] }`. Each message reference carries its display name, message path,
receipt path, rights entry kind, and entry timestamp. Each receipt file is
`{ "salt": "<64 lowercase hex>", "receipt": <Proof Core receipt>, "checkpoint":
"<signed checkpoint>" }`; the duplicated checkpoint must equal the receipt's
checkpoint.
All numeric values in Board-pack metadata are integers; timestamps are Unix
seconds and must not contain fractional seconds.

`manifest.json` is `{ "v": 1, "files": { "<path>": "<sha256 hex>", ... } }`.
The hashes cover every other archive file, including `VERIFY.md`. The manifest
does not hash itself: a self-hash would be recursive. Verifiers reject missing,
extra, duplicate, or unsafe paths and verify every listed hash before verifying
message receipts.

Run the independent verifier with a trusted log key:

```
driped-verify rights board-pack.zip --log-key <vkey>
```

## Email templates

Templates are plain text and versioned by `TEMPLATE_VERSION`. They are
communication aids **pending privacy-lawyer review**, not legal advice. The
default commencement boundary is `2027-05-13T00:00:00+05:30`; callers may
override the clock boundary for tests or configured deployments. Courtesy
templates request voluntary consideration before commencement; statutory
templates cite the relevant Act sections and Rule 14.
