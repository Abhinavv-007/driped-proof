# Driped Proof

Driped Proof is an interoperable transparency-log toolkit. The first release
contains the protocol specification and the portable `@driped/proof` library.

See [`spec/`](spec/README.md) for the v0.1 protocol and threat model.

Operational references:

- [Worker deployment reference](docs/operators/deploy.md)
- [Verifier commands](docs/verify.md)

## Driped Audit

Driped Audit provides hosted encrypted or commit-only audit logs, searchable
evidence, signed exports, and scheduled subject erasure. See
[`spec/audit.md`](spec/audit.md), [`docs/audit/dpa.md`](docs/audit/dpa.md),
and the `@driped/audit` / `driped-audit` SDKs. The DPA is a draft pending legal
review.

```sh
pnpm install
pnpm -r build
pnpm lint
pnpm typecheck
pnpm test
pnpm test:diff
```
