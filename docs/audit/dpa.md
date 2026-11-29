# Data Processing Addendum — Driped Audit

**Pending legal review. This document is a product draft, not legal advice or
an executed agreement.**

## Roles and processing

For hosted Audit logs, the customer is the controller and Driped Proof is the
processor for event data submitted by the customer. Driped processes event
fields, account and tenant membership data, API-key metadata, usage and
security records, and support data only to provide and secure the service.
Commit-only logs contain customer-generated commitments and timestamps rather
than hosted event payloads.

## Customer instructions and retention

The customer is responsible for choosing lawful event fields and excluding
unnecessary personal data. Hosted event payloads are encrypted at rest. The
configured retention period is 365–3650 days, defaulting to 400 days. Subject
erasure schedules destruction of the subject DEK after the retention deadline;
the transparency proof remains while the encrypted payload is no longer
recoverable.

## Subprocessors and security

The production subprocessor list, regions, transfer mechanisms, incident
contacts, and security-control details require completion and approval before
this draft is used. Driped applies access controls, encryption, rate limits,
audit trails, retention controls, and incident-response procedures appropriate
to the service.

## Requests and incidents

The customer should submit data-subject requests and security incidents through
the agreed support channel. Driped will assist the customer with requests
within the scope of the service and notify the customer of confirmed personal
data breaches as required by the final executed agreement.

## Deletion and return

On termination, customers may export retained data while their account and
keys remain active. Payloads are deleted according to the configured retention
and erasure schedules. The final agreement must define backup deletion,
termination windows, and any exceptions.
