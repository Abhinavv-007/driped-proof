# Proof Core protocol v0.1

## Entries and commitments

Entries are UTF-8 JSON canonicalized with RFC 8785 JCS:
`{"v":1,"kind":string,"t":integer,"c":lowercase-hex-SHA256}`. The commitment is
`c = SHA-256(salt || UTF8(JCS(event)))` for a fresh 32-byte salt. The event and
salt stay with their owner. An entry is prefixed in a C2SP bundle by a
big-endian uint16 length; lengths must be less than 65,536.

## Logs and origins

The origin identifies one independent append-only log:

| Purpose | Origin                              |
| ------- | ----------------------------------- |
| Rights  | `proof.driped.in/rights`            |
| Audit   | `proof.driped.in/audit/<tenant>`    |
| Ballot  | `proof.driped.in/ballot/<election>` |
| Root    | `proof.driped.in/root`              |

The Merkle tree uses RFC 6962/9162 SHA-256 hashing (`0x00 || entry` leaves,
`0x01 || left || right` interior nodes). Tiles use C2SP `tlog-tiles` v1.0.0:
height 8, width 256, immutable `tile/<L>/<N>[.p/<W>]` resources, and immutable
`tile/entries/<N>[.p/<W>]` bundles. Mutable checkpoints are at `/checkpoint`.
Receipts bind an entry, its index, an inclusion proof, and a signed checkpoint.

## Checkpoints and keys

Checkpoint note text contains origin, decimal tree size without leading zeros,
base64 root hash, then optional non-empty extension lines. The full signed note
uses C2SP signed-note and tlog-checkpoint formats. Log signing keys are derived
from a master seed with HKDF-SHA256 and info
`driped-proof/log-key/v1/<origin>`. Key material is never part of a receipt.
Verifier-key parsing splits only at the first two `+` characters because the
remaining Base64 key material may itself contain `+`. Log keys use signature
type `0x01`; witnesses use Ed25519 cosignature/v1 type `0x04` only. Cosigners
are distinct by `(name, key ID)`, and a signature timestamp more than 10
minutes ahead of the verifier's current time is rejected. The launch policy
requires two of three configured witnesses before treating a receipt as final.

## Worker RPC and HTTP

The proof-core Worker exposes `append(origin, entries)`, `appendAsync(origin,
entries)`, `receipt(origin, index)`, `consistency(origin, oldSize)`,
`signReadUrl(origin, ttlSeconds)`, and `verifierKey(origin)` over Worker RPC.
Entries are canonical-decoded before queuing; each is under 64 KiB and each
call accepts at most 1,000 entries. `appendAsync` returns lowercase-hex leaf
hashes as deterministic pending IDs. HTTP has no write route.

Public GET/HEAD routes are `/healthz`, `/logs`, `/alerts`,
`/<origin-path>/checkpoint`, and `/<origin-path>/tile/...`. A private audit
read requires `exp=<unix-seconds>` and `sig=<base64url-HMAC>`, where
`sig = HMAC-SHA256(READ_TOKEN_KEY, UTF8(origin + "|" + origin-path + "|" +
exp))`. The signature binds to the origin path prefix, not an individual
resource, so clients reuse the same `exp` and `sig` for that origin's
checkpoint, hash tiles, and entry bundles. The CLI `--base` accepts a query
suffix and appends it to every request. Invalid or expired tokens return 404.
Public reads have wildcard CORS; security headers are applied to every
response.

The sequencer writes every changed immutable R2 tile and entry bundle before
committing its RightEdge, size, checkpoint, leaves, and pool deletions in one
SQLite transaction. The mutable checkpoint object is published after the
transaction. A crash before the transaction leaves sequencer state unchanged;
replaying the batch writes byte-identical tile and bundle objects.

Every minute, the Worker monitors each log's consistency and records failures
in `/alerts`. For each changed log checkpoint body it appends a root entry
`{v:1,kind:"root.checkpoint",t,c}`, with `c` equal to lowercase-hex
SHA-256 of the checkpoint body. It posts the new root checkpoint to configured
tlog-witness instances as `old <size>\n<base64 proof hash per line>\n\n<signed
checkpoint>`. A 409 response supplies the witness's current size and is
retried once. The Worker verifies returned type-`0x04` cosignature lines and
publishes the cosigned root checkpoint only when the configured quorum is
met. The initial policy is 2-of-3 distinct witnesses; cosigners are counted
by `(name, key ID)`, and timestamps more than ten minutes in the future are
rejected.

## Receipts

A receipt is JSON with exactly these fields: `v` (1), `origin`, zero-based
`index`, Base64 `entry` bytes, the full signed `checkpoint`, and an array of
Base64 SHA-256 hashes in `proof`. The entry bytes are canonical JCS for a
`LogEntry`.

```json
{
  "v": 1,
  "origin": "proof.driped.in/rights",
  "index": 42,
  "entry": "<base64-encoded canonical LogEntry>",
  "checkpoint": "<complete signed C2SP checkpoint note>",
  "proof": ["<base64 SHA-256 hash>"]
}
```

Applications may additionally require an exact expected origin or a
lowercase-hex commitment. Expected commitments are compared in constant time.

## Ballot entries

Ballot logs use the same uniform `{v,kind,t,c}` entry shape as every other
origin. Proof Core stores only the commitment entry and its transparency
proofs; ballot bodies are published separately by ballot-api. For a ballot,
`c` is SHA-256 of the canonical JCS ballot bytes.

## Verification and caching

Verifiers validate the note signature against explicitly configured keys, check
checkpoint origin and tree size, and verify the RFC 6962 inclusion path. A
checkpoint alone does not establish freshness or consistency with a previously
seen head; callers that retain a prior head must verify an RFC 9162 consistency
proof. For an old tree of size zero, the consistency proof must be empty and
the old root must equal SHA-256 of the empty byte string. Immutable
tiles/bundles can be cached for one year. `/checkpoint` is mutable and should
be cached only briefly.
