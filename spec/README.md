# Driped Proof specification

Version 0.1 of the shared-log format is described in
[`proof-core.md`](proof-core.md). Security assumptions and adversaries are in
[`threat-model.md`](threat-model.md). Go reference code and published test
vectors live in `gen/` and `vectors/`.

Driped Audit's hosted and commit-only event, export, and verification formats
are specified in [`audit.md`](audit.md). The independent TypeScript and Python
verifiers consume its ZIP vectors from `vectors/`.
