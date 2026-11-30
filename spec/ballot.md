# Glass Ballot cryptographic spec v0.1

All byte strings are little-endian unless stated. The group is ristretto255
(RFC 9496), with standard base point `G` and order
`ℓ = 2^252 + 27742317777372353535851937790883648493`. Elements are encoded as
32-byte canonical ristretto encodings. Decoding rejects non-canonical
encodings and rejects the identity where an element must be non-identity
(public keys and ciphertext `α`). Scalars are 32-byte little-endian values
less than `ℓ`; non-canonical encodings are rejected.

## 1. Hashing

`H(tag, items...)` is SHA-512 over:

```text
u32be(len(tag)) || tag(UTF-8) || item_1 || ... || item_n
```

Each item is encoded as follows:

| Item    | Encoding |
| ------- | -------- |
| element | `0x01    |     | 32 bytes`         |
| scalar  | `0x02    |     | 32 bytes`         |
| bytes   | `0x03    |     | u32be(len)        |     | bytes` |
| string  | `0x04    |     | u32be(len(UTF-8)) |     | UTF-8` |
| uint    | `0x05    |     | u64be(value)`     |

`Hs(tag, items...)` interprets the 64-byte `H` output as a little-endian
integer and reduces it modulo `ℓ`.

Exact tags:

- `glass-ballot/v1/keygen-pok`
- `glass-ballot/v1/share-enc`
- `glass-ballot/v1/ballot-range`
- `glass-ballot/v1/ballot-sum`
- `glass-ballot/v1/decrypt`
- `glass-ballot/v1/tracker`

Every challenge hashes the full statement: `manifestHash`, election public key
`K` where available, statement group elements, and prover commitments in the
order specified below.

## 2. Manifest and log entries

The manifest is canonicalized with JCS (RFC 8785):

```json
{
  "v": 1,
  "id": "<election id, [a-z0-9][a-z0-9-]{7,62}>",
  "title": "string, 1..200 characters",
  "org": "string, 0..200 characters",
  "questions": [
    {
      "id": "string",
      "title": "string",
      "min": 0,
      "max": 1,
      "options": [{ "id": "string", "label": "string" }]
    }
  ],
  "opens": 0,
  "closes": 1,
  "trustees": { "n": 1, "k": 1 },
  "trusteeNames": ["trustee name"],
  "voters": 1,
  "clientBundleHash": "<lowercase SHA-256 hex>"
}
```

Constraints: 1–20 questions; 2–50 options per question; integer
`0 ≤ min ≤ max ≤ options`; ids are unique and match `[A-Za-z0-9_-]{1,32}`;
`1 ≤ trustees.n ≤ 7`; `1 ≤ trustees.k ≤ trustees.n`; `trusteeNames` has `n`
elements; and `voters ≥ 1`. The manifest id matches
`^[a-z0-9][a-z0-9-]{7,62}$`. `manifestHash = SHA-256(JCS(manifest))`.

Proof Core entries have one uniform format:

```json
{"v":1,"kind":"<kind>","t":<integer>,"c":"<lowercase SHA-256 hex>"}
```

The exact entry bytes are the JCS encoding of that object. The commitment is
`c = hex(SHA-256(JCS(body)))`. The full public body is published by
`ballot-api` at immutable R2 key `ballot/<id>/bodies/<index>.json`; no salt is
used because bodies are public. Each entry and body must stay below 64 KiB. Credentials are
split into chunks of at most 1,000 keys, using body
`{"chunk":i,"of":n,"keys":[...]}`. Entry 0 is `ballot.manifest`, whose body is
the manifest and whose commitment is `manifestHash`.

The exact event order and body schemas are specified in §11.

## 3. Trustee key ceremony

There are `n` trustees and threshold `k`. Trustee `i ∈ {1..n}` chooses a
communication secret `e_i` and publishes `E_i = e_i·G`. It also chooses the
degree-`k-1` polynomial

```text
P_i(x) = a_{i,0} + a_{i,1}x + ... + a_{i,k-1}x^(k-1)
```

and publishes `K_{i,j} = a_{i,j}·G`.

The `ballot.trustee-commit` body is:

```text
{"index":i,"E":E_i,"Epok":{"c":c_E,"u":u_E},
 "K":[K_i,0..K_i,k-1],"pok":[{"c":c_i,j,"u":u_i,j}]}
```

For each `K_{i,j}`, choose random `w`, set `h = w·G`, and compute:

```text
c = Hs(keygen-pok, bytes manifestHash, uint i, uint j,
       element K_i,j, element h)
u = w + c·a_i,j
```

The proof for `E_i` uses the same construction with `j=255`. The compact
`{c,u}` proof does not transmit `h`; the verifier recomputes
`h = u·G − c·K_{i,j}` (or `h = u·G − c·E_i`) and checks that `c` equals the
challenge computed from that `h`.

Before encrypting a ballot, voter clients verify signed receipts for log
indices `0..n` against the pinned election origin and verifier key. These bind
the manifest and each trustee commitment to the log; board response bodies
alone are not trusted.

After all commitments are logged, trustee `i` publishes a `ballot.trustee-shares`
body containing, for each other trustee `m`, an encrypted share of `P_i(m)`.
Choose fresh random `r`, set `R = r·G` and `Z = r·E_m`, and derive:

```text
key material = SHA-512(H(share-enc, bytes manifestHash, uint i, uint m,
                        element R, element Z))
AES-256-GCM key = first 32 bytes of key material
nonce = 12 zero bytes
AAD = manifestHash || u32be(i) || u32be(m)
plaintext = 32-byte little-endian scalar P_i(m)
```

The body is `{index:i, shares:[{to:m, R, ct}]}`, where `ct` is the
base64-encoded AES-256-GCM ciphertext and authentication tag.

Trustee `m` decrypts each share it received and checks:

```text
P_i(m)·G == Σ_j m^j·K_{i,j}
```

On failure it publishes a complaint. In v1, a complaint aborts the ceremony,
which must restart; the UI shows which trustee's share failed.

The joint election key is `K = Σ_i K_{i,0}`. Trustee `m`'s secret share is
`s_m = Σ_i P_i(m)`, and its public verification key is
`S_m = Σ_i Σ_j m^j·K_{i,j}`.

Each trustee's browser stores an encrypted backup of JSON `{e_i, a_{i,*}, s_i}`
using AES-256-GCM with a key derived by PBKDF2-SHA256 from the passphrase, a
16-byte salt, and 600,000 iterations. Shares never leave the browser in
plaintext.

## 4. Voter credentials

The credential authority's browser generates a 32-byte Ed25519 seed per voter.
The public credential is its Ed25519 public key. The published
`ballot.credentials` bodies contain the sorted public keys in lowercase hex,
with total count equal to `manifest.voters`, split into the chunks described in
§2.

The private invite link is
`https://abhnv.in/glass-ballot/e/<id>#c=<base64url seed>`. The fragment is never sent
to the server. The credential authority exports a CSV `email,link`; Driped
never receives it.

## 5. Ballot encryption and proofs

For question `q`, option `o`, and value `m ∈ {0,1}`, choose random `r` and
encrypt:

```text
(α, β) = (r·G, r·K + m·G)
```

The range proof is a disjunctive Chaum–Pedersen proof over `V={0,1}`. The
per-question sum proof is over `V={min..max}` for ciphertext
`(Σα, Σβ)` with randomness `R=Σr`.

For the true value `v*` with randomness `r`, choose `w` and set
`a_v* = w·G`, `b_v* = w·K`. For every other `v ∈ V`, choose random `c_v,u_v`
and set:

```text
a_v = u_v·G − c_v·α
b_v = u_v·K − c_v·(β − v·G)
```

Then compute:

```text
c = Hs(tag, bytes manifestHash, element K, bytes credentialPub(32),
       string q, string o_or_"__sum__", element α, element β,
       [for v in V ascending: uint v, element a_v, element b_v])
c_v* = c − Σ(v ≠ v*) c_v  (mod ℓ)
u_v* = w + c_v*·r  (mod ℓ)
```

The proof is the list over ascending `v` of `{c_v,u_v}`. Commitments are
recomputed by the verifier. Use tag `ballot-range` for options and
`ballot-sum` for the per-question sum. To verify, recompute the commitments and
challenge and check `Σ c_v == c`.

The ballot body is JCS:

```text
{v:1, election:id, credential:hex pub, prev:tracker digest or "",
 answers:[{q, choices:[{o, alpha, beta, proof:[{c,u}]}],
            sumProof:[{c,u}]}],
 sig}
```

Elements and scalars are lowercase hex. The Ed25519 signature by the
credential is over:

```text
"glass-ballot/v1/ballot\n" || manifestHash ||
SHA-256(JCS(ballot without sig))
```

The tracker is `SHA-256("glass-ballot/v1/tracker" || JCS(ballot with sig))`,
encoded in RFC 4648 base32 without padding and displayed in groups of four.

## 6. Cast or challenge

Before casting, the client shows the tracker. A challenge reveals `(r,m)` for
every ciphertext. The voter or a second device checks `α == r·G`,
`β == r·K + m·G`, and that the proofs verify. A challenged ballot is
discarded and never cast; the client re-encrypts with fresh randomness.

## 7. Casting rules

`ElectionRoom` accepts a ballot iff the room is open and
`opens ≤ now < closes`; the credential is in the published list; the signature
is valid; every proof verifies; and answers cover each question exactly once
with every option exactly once in manifest order. Revoting is allowed; the
last accepted ballot per credential counts. `ballot.cast` contains the full
ballot body.

## 8. Tally

At close, for each `(q,o)`, sum `(α,β)` over the last ballot per credential to
obtain `(A,B)`. Trustee `m` publishes `D_m = s_m·A` and a compact
Chaum–Pedersen proof `{c,u}` of equal discrete logs. Choose `w`, then:

Trustee clients verify the signed closed-election bundle and recompute `(A,B)`
locally before producing a partial decryption; API-supplied aggregates are not
trusted.

```text
a = w·G
b = w·A
c = Hs(decrypt, bytes manifestHash, element K, uint m, string q, string o,
       element S_m, element A, element D_m, element a, element b)
u = w + c·s_m
```

The proof does not transmit `a` and `b`. The verifier recomputes
`a = u·G − c·S_m` and `b = u·A − c·D_m`, then checks that `c` equals the
challenge computed from those values and the statement above.

For any set `T` of `k` trustees, compute:

```text
λ_m = Π(j∈T, j≠m) j/(j−m) mod ℓ
M = B − Σ(m∈T) λ_m·D_m = t·G
```

Recover `t ∈ [0, #counted ballots]` using baby-step giant-step. The
`ballot.result` body is `{counted, totals:{q:{o:t}}, trustees:[T]}`.

## 9. Verifier obligations

Replay the election log: verify the manifest hash; ceremony PoKs and joint key;
credential count equals `manifest.voters`; every cast ballot's signature,
membership, and proofs; timing within the election window and log order around
open/close; last-ballot-per-credential selection; recomputed `(A,B)`; every
partial-decryption proof; Lagrange combination; totals against
`ballot.result`; and the log checkpoint/root for every entry.

## 10. Election bundle and verifier interface

V1 verifiers consume one local JSON bundle, from a JSON file or standard input
when the path is `-`. There is no network fetching. Ballot-api may later serve
the same file at `GET /v1/elections/<id>/export`.

```json
{
  "v": 1,
  "origin": "proof.abhnv.in/ballot/<id>",
  "checkpoint": "<signed checkpoint note text>",
  "entries": [{ "index": 0, "entry": "<base64 of exact entry bytes>", "body": {} }]
}
```

The bundle contains no log key. The caller pins it. Python requires
`--log-key <vkey>` and accepts repeatable `--witness-key <vkey>` plus
`--min-cosigners N` (default 0). TypeScript accepts equivalent `opts`. Verify
the checkpoint signature with the pinned log key and configured cosigners;
enforce the requested witness threshold. The checkpoint origin must equal the
bundle origin, and its election id must equal `manifest.id`.

`entries` has exactly `checkpoint.size` elements; entry at position `i` has
`index == i`. Each base64 entry is parsed strictly as canonical JCS
`{"v":1,"kind":...,"t":...,"c":...}` and uses the same validation rules as
Proof Core `decodeEntry`. For each entry, require
`c == hex(SHA-256(JCS(body)))`. Recompute the RFC 6962 tree root from the leaf
hashes of all exact entry bytes and require it to equal `checkpoint.root`.
Full replay and root verification replace per-entry inclusion proofs.

Entry 0 is `ballot.manifest`. Entry kinds follow the ceremony order in §§2–3.
Every `ballot.cast` occurs after `ballot.open` and before `ballot.close` in log
order; cast timestamps also satisfy the election window. Then perform all §9
checks.

The shared first-error code enum is:

| Code                   | Meaning                                           |
| ---------------------- | ------------------------------------------------- |
| `BUNDLE_INVALID`       | Bundle shape or origin is invalid                 |
| `CHECKPOINT_INVALID`   | Checkpoint note or checkpoint fields are invalid  |
| `CHECKPOINT_UNTRUSTED` | Pinned log signature is invalid                   |
| `CHECKPOINT_ORIGIN`    | Checkpoint origin or election id does not match   |
| `COSIGNER_THRESHOLD`   | Required witness threshold is not met             |
| `ENTRY_COUNT`          | Entry count differs from checkpoint size          |
| `ENTRY_INDEX`          | An entry index differs from its position          |
| `ENTRY_INVALID`        | An entry is invalid or non-canonical              |
| `BODY_COMMITMENT`      | Entry commitment differs from its body hash       |
| `ROOT_MISMATCH`        | Recomputed log root differs from checkpoint root  |
| `MANIFEST_INVALID`     | Manifest schema or id is invalid                  |
| `EVENT_ORDER`          | Entry kinds or ballot timing are out of order     |
| `CEREMONY_INVALID`     | Trustee ceremony proof or joint key is invalid    |
| `DKG_DEGENERATE_KEY`   | The combined election key is the identity         |
| `CREDENTIALS_INVALID`  | Credential set or count is invalid                |
| `BALLOT_INVALID`       | Ballot membership, signature, or proof is invalid |
| `TALLY_INVALID`        | Decryption proof, tally, or result is invalid     |

`verifyElectionBundle(bundle, opts)` returns
`{ok, errors:[...], totals}`. The verifier reports the first failing code in
`errors`; on failure, `totals` is `null`. Python and TypeScript return the same
`ok`, first error code, and totals for each vector.

Python runs as `python -m driped_verify ballot <file-or-> --log-key <vkey>`.
It supports repeatable `--witness-key` and `--min-cosigners` options. It writes
the verification report JSON to stdout and exits 0 when verified, 1 when
verification fails, and 2 for usage or input parse errors.

Regenerate the deterministic shared vectors from the repository root with:
`GENERATE_BALLOT_VECTORS=1 pnpm --filter @driped/ballot-crypto exec vitest run test/generate-vectors.test.ts`.
The generator rebuilds the body commitments, entry bytes, Merkle root, and
signed checkpoint for each semantic mutation.

## 11. Canonical body schemas

Encodings: group elements and scalars = lowercase hex, exactly 64 chars (32 bytes, canonical). Ed25519 sig = lowercase hex 128 chars.
Credential pub = lowercase hex 64. `ct` = standard base64 WITH padding (RFC 4648 §4) of 48 bytes (32-byte scalar ciphertext + 16-byte GCM tag).
Integers are JSON integers (safe range). Indices are 1-based trustee indices. No extra keys allowed anywhere (verifier rejects unknown keys).
Proofs are always sent compact as challenge/response; verifiers recompute commitments.

- `ballot.manifest`: body = manifest (§2).
- `ballot.trustee-commit`: `{"index":i,"E":el,"Epok":{"c":sc,"u":sc},"K":[el × k],"pok":[{"c":sc,"u":sc} × k]}`.
  PoK compact form: prover computes h=w·G, c=Hs(keygen-pok, bytes manifestHash, uint i, uint j, element X, element h), u=w+c·x;
  verifier recomputes h = u·G − c·X and checks c == Hs(...same with recomputed h). j = 0..k-1 for K[j]; j = 255 for E.
- `ballot.trustee-shares`: `{"index":i,"shares":[{"to":m,"R":el,"ct":b64} ...]}` — exactly n−1 shares, every m≠i once, sorted by `to` ascending.
- `ballot.credentials`: `{"chunk":c (0-based),"of":N,"keys":[pub ...]}` — chunks published in order 0..N−1, ≤1000 keys each; the concatenation is strictly ascending (unique) and its length == manifest.voters.
- `ballot.open`: `{"election":id}`. `ballot.close`: `{"election":id}`.
- `ballot.cast`: body = ballot object (§5) including `sig`; `alpha`,`beta` el; proof items `{"c":sc,"u":sc}`.
- `ballot.partial-decrypt`: `{"index":m,"decryptions":[{"q":qid,"o":oid,"D":el,"proof":{"c":sc,"u":sc}} ...]}` — one per (q,o) in manifest order.
  Compact CP: verifier recomputes a = u·G − c·S_m, b = u·A − c·D_m and checks c == Hs(decrypt, ...as §8 with recomputed a,b).
- `ballot.result`: `{"counted":int,"totals":{qid:{oid:int}},"trustees":[m ascending, length k]}`.
  Log order: manifest; n× trustee-commit (each index once, any order); n× trustee-shares (only after all commits); credentials chunks; open; cast*; close; ≥k partial-decrypt (each index once); result (last entry). Anything else → error.

## 12. Revote chaining (lead decision, fixes replay of superseded ballots)

Ballot object gains required key `"prev"`: "" for a credential's first cast, otherwise the lowercase hex SHA-256 tracker digest (32 bytes, the value whose base32 is shown) of that credential's previous ACCEPTED cast. `prev` is covered by `sig` and the tracker. Casting rule & verifier: a cast is valid only if its `prev` equals the digest of the credential's current last accepted cast ("" if none); a ballot whose tracker equals an already accepted one is a duplicate and rejected. Election id regex: `^[a-z0-9][a-z0-9-]{7,62}$` (matches Proof Core origin ids, 8..63 chars).

## Decisions

- Ballot bundle and body numbers are restricted to safe JSON integers before JCS hashing. This keeps the ballot verifier's accepted JSON subset identical in TypeScript and Python, even though the shared Proof Core JCS helper also supports finite fractional numbers.
- A manifest must have `opens < closes`; empty or reversed election windows are rejected.
- The deterministic vector file uses `valid` and `validRevote` bundles, a `mutations` array of `{name,bundle,expected}`, and `ristrettoMultiplications` entries of `{scalar,element}`. The revote case proves last-ballot selection can change the winner. The 25-voter end-to-end case is also built in the TypeScript test fixture.
- Trustee backup plaintext uses the spec's `{e_i,a_i,s_i}` fields. New local encrypted backups use `{v:2,salt,nonce,ciphertext}` with padded Base64 salt, nonce, and ciphertext; the plaintext also contains the election id, manifest digest, and trustee index, authenticated by AES-GCM. Restore accepts legacy v1 backups as unbound (`context: undefined`) but the app refuses them for election use.
- Oversized bodies map to `BODY_COMMITMENT`, the shared body-validation error; entries and bodies must each be smaller than 64 KiB.
