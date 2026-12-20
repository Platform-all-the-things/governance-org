# Security Architecture Decision Records (SEC-ADR)

This directory holds the organisation's Security Architecture Decision Records (`SEC-ADR-n`), renamed from the initial planning gates `D-1` through `D-6` in the platform capability blueprint and security master plan.

## Index

| ID | Former Gate | Title | Status | File |
|---|---|---|---|---|
| `SEC-ADR-1` | `D-1` | Tenant Isolation and Region-Scoped ABAC | Accepted | [SEC-ADR-1-tenant-isolation.md](SEC-ADR-1-tenant-isolation.md) |
| `SEC-ADR-2` | `D-2` | Hash-Only Audit Logs and PDPA Erasure | Accepted | [SEC-ADR-2-audit-and-pdpa-erasure.md](SEC-ADR-2-audit-and-pdpa-erasure.md) |
| `SEC-ADR-3` | `D-3` | Single LLM Egress Boundary via LiteLLM | Accepted | [SEC-ADR-3-llm-egress-boundary.md](SEC-ADR-3-llm-egress-boundary.md) |
| `SEC-ADR-4` | `D-4` | Unified Admin Audit Trail in Loki | Accepted | [SEC-ADR-4-admin-audit-trail.md](SEC-ADR-4-admin-audit-trail.md) |
| `SEC-ADR-5` | `D-5` | Control Framework Mapping Rubric | Accepted | [SEC-ADR-5-control-framework-rubric.md](SEC-ADR-5-control-framework-rubric.md) |
| `SEC-ADR-6` | `D-6` | Four-Tier Data Classification and Deterministic PDP | Accepted | [SEC-ADR-6-data-classification-and-pdp.md](SEC-ADR-6-data-classification-and-pdp.md) |

## Authoring Rules

Every ADR file in this directory must:

1. Use the filename pattern `SEC-ADR-<n>-<kebab-slug>.md` (or `ADR-<n>-<kebab-slug>.md` for non-security ADRs) with a unique ID matching its `# <ID>: <Title>` heading.
2. Include non-empty `## Status`, `## Context`, `## Decision`, and `## Consequences` sections.
3. Pass `python3 lint/adr_lint.py docs/adr` in CI.
