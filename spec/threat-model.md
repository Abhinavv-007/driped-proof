# Threat model

## Invariants

- Entries are append-only and indexed once; proofs bind an entry to one
  checkpoint.
- A verifier accepts a checkpoint only after a configured signature verifies.
- A verifier can check tree inclusion without trusting the log server.
- Log entries contain commitments, never message contents or personal data.
- Deleting the event salt (or its encryption key) makes a commitment
  computationally unlinkable to the event.
- Witnesses only cosign checkpoints consistent with their previously stored
  tree head.

## Attacker table

| Attacker capability                           | Mitigation                                                | Residual risk                                            |
| --------------------------------------------- | --------------------------------------------------------- | -------------------------------------------------------- |
| Log serves a false root or altered entry      | Signed checkpoints and independent inclusion verification | A compromised signing key can sign a fork                |
| Log presents different views                  | Consistency proofs and independent root witnesses         | Witness collusion or simultaneous compromise             |
| Network modifies tiles or receipts            | Hash verification against a signed checkpoint             | Availability and traffic analysis                        |
| Storage operator reads retained log data      | Commit-only entries and client-held salts                 | Metadata such as time, origin, and event kind is visible |
| Parser receives malformed or oversized inputs | Strict bounded parsers and typed failures                 | Resource exhaustion still needs deployment limits        |
| Signing key is stolen                         | Key rotation and witness checks                           | Already signed fraudulent checkpoints cannot be erased   |
