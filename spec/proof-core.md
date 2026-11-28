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

## Verification and caching

Verifiers validate the note signature against explicitly configured keys, check
checkpoint origin and tree size, and verify the RFC 6962 inclusion path. A
checkpoint alone does not establish freshness or consistency with a previously
seen head; callers that retain a prior head must verify an RFC 9162 consistency
proof. For an old tree of size zero, the consistency proof must be empty and
the old root must equal SHA-256 of the empty byte string. Immutable
tiles/bundles can be cached for one year. `/checkpoint` is mutable and should
be cached only briefly.
