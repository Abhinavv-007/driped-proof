# Verification commands

Install dependencies from the repository root with `pnpm install`. Build the
TypeScript workspaces with `pnpm -r build`.

## TypeScript `driped-verify`

Run `node packages/verify-cli/dist/bin.js --help` for the installed CLI. It
supports checkpoints, individual receipts, tiled-log inclusion and
consistency, and Audit bundles:

```sh
node packages/verify-cli/dist/bin.js receipt receipt.json --key "$LOG_VKEY" \
  --origin proof.abhnv.in/rights --commitment "$COMMITMENT" \
  --cosigner "$WITNESS_VKEY_1" --cosigner "$WITNESS_VKEY_2" --min-cosigners 2
node packages/verify-cli/dist/bin.js checkpoint checkpoint.txt --key "$LOG_VKEY" \
  --cosigner "$WITNESS_VKEY_1" --min-cosigners 1
node packages/verify-cli/dist/bin.js tile-inclusion --base https://proof.abhnv.in \
  --index 42 --key "$LOG_VKEY"
node packages/verify-cli/dist/bin.js consistency --base https://proof.abhnv.in \
  --old old-checkpoint.txt --key "$LOG_VKEY"
node packages/verify-cli/dist/bin.js audit audit-export.zip --log-key "$AUDIT_LOG_VKEY"
```

The TypeScript CLI accepts versioned receipt files downloaded from the Glass Ballot booth as is.

The CLI only permits HTTPS URLs, or HTTP on localhost, for fetched log
resources. TypeScript CLI commands do not accept Board-pack ZIPs or ballot
bundles.

## Python verifier

Install the verifier from the repository root:

```sh
python -m pip install -r verifier-py/requirements.txt -e verifier-py
```

Python verifies Board packs, ballot bundles, and Audit exports. Ballot bundles
are JSON; Rights Board packs and Audit exports are ZIP files.

```sh
python -m driped_verify rights board-pack.zip --log-key "$RIGHTS_LOG_VKEY"
python -m driped_verify ballot election-bundle.json --log-key "$BALLOT_LOG_VKEY" \
  --witness-key "$WITNESS_VKEY_1" --witness-key "$WITNESS_VKEY_2" --min-cosigners 2
python -m driped_verify audit audit-export.zip --log-key "$AUDIT_LOG_VKEY"
```

Use `-` instead of the ballot JSON filename to read the bundle from standard
input. The ballot verifier accepts repeated `--witness-key` options and
`--min-cosigners` (a non-negative integer).

## Pure-Dart receipt verification

`dart/driped_proof` exposes a library API for receipts; it does not provide a
CLI, Board-pack, ballot-bundle, or Audit-bundle verifier. From that directory:

```sh
dart pub get
dart test
```

Application code decodes the receipt JSON to a map and calls
`verifyReceipt(receipt, logVerifierKey, witnessKeys: pinnedWitnessKeys,
expectedOrigin: 'proof.abhnv.in/rights')`. `VerificationResult` reports
`origin`, `signature`, `inclusion`, optional `consistency`,
`cosignatureCount`, `cosignaturesEvaluated`, `pinnedWitnessCount`, and
`isFinal`; inclusion is `null` until the log signature verifies, and witness
checks are pending while `cosignaturesEvaluated` is false. Finality requires
three distinct pinned witness keys and at least two verified cosignatures.
