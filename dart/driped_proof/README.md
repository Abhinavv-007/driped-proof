# driped_proof

Pure-Dart verification for Driped Proof receipts. The library verifies strict
log entries, C2SP signed notes and verifier keys, Ed25519 log signatures,
RFC 6962 inclusion and consistency proofs, and timestamped Ed25519
`cosignature/v1` witnesses.

```dart
import 'dart:convert';

import 'package:driped_proof/driped_proof.dart';

final receipt = jsonDecode(receiptJson) as Map<String, Object?>;
final result = await verifyReceipt(
  receipt,
  logVerifierKey,
  witnessKeys: pinnedWitnessKeys,
  expectedOrigin: 'proof.driped.in/rights',
);
if (!result.ok) {
  throw StateError(result.errors.join(', '));
}
if (!result.isFinal) {
  print('Receipt is valid but not final: fewer than 2 pinned witnesses');
}
```

The public API is `verifyReceipt`, `verifyInclusion`, and
`verifyConsistency`. Receipt results separately report origin, log signature,
inclusion, consistency, and verified cosignatures. Inclusion is `null` until
the log signature verifies; `cosignaturesEvaluated` distinguishes pending
witness checks from an evaluated count of zero. A receipt is final only when at
least two of three distinct pinned witness keys verify.

Flutter applications can use the same package without Flutter-specific
dependencies:

```dart
final result = await verifyReceipt(
  jsonDecode(receiptJson) as Map<String, Object?>,
  trustedLogKey,
  witnessKeys: trustedWitnessKeys,
);
setState(() => receiptStatus = result.isFinal ? 'Verified' : 'Not final yet');
```

ML-DSA-44 verification is future work; this package currently supports Ed25519.
