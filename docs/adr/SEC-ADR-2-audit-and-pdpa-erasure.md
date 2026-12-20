# SEC-ADR-2: Hash-Only Audit Logs and PDPA Erasure

- **ID:** SEC-ADR-2
- **Former Gate:** D-2
- **Date:** 2026-12-20
- **Owner:** platform-security

## Status

Accepted

## Context

Order-to-cash hold reviews require an immutable, end-to-end audit trail linked by a single `correlation_id`. At the same time, privacy regulations such as Malaysia PDPA require the ability to erase personal data on request. Writing raw customer PII or free-text hold notes into append-only audit logs creates an irreconcilable conflict between audit immutability and erasure.

## Decision

1. Emit hash-only structured audit records containing `correlation_id`, entity IDs, actor role, agent ID, decision outcome, `fields_masked[]`, and `payload_sha256`.
2. Never write raw PII, customer names, email addresses, or free-text `hold.notes` into immutable audit logs, ledger entries, or dead-letter records.
3. Keep erasable personal data in a separate mock PII vault pattern so erasure removes the vault entry while preserving cryptographic proof in the audit trail.

## Consequences

- **Positive:** Satisfies both tamper-evident auditability and right-to-erasure workflows without rewriting immutable log streams.
- **Negative:** Investigators must correlate hashes against authorized source records rather than reading full payloads directly in logs.
- **Follow-up:** Audit trail and async dead-letter tests assert that raw payloads and PII never appear in stored audit entries.
