# SEC-ADR-4: Unified Admin Audit Trail in Loki

- **ID:** SEC-ADR-4
- **Former Gate:** D-4
- **Date:** 2026-12-20
- **Owner:** platform-observability

## Status

Accepted

## Context

Security incidents and compliance reviews require correlating administrative actions across source control, cluster control planes, and ingress gateways. Without a unified log sink, privilege changes, ruleset edits, and gateway access decisions remain fragmented across tools.

## Decision

1. Stream GitHub organisation audit events, Kubernetes API server audit logs, and `agentgateway` access logs into Loki with structured labels for environment, actor, and correlation ID.
2. Use short retention in the showcase cluster to keep local and CI resource footprints minimal, while preserving the exact ingestion schema required for longer-retention production sinks.
3. Require that administrative actions (such as kill-switch transitions and promotion approvals) emit structured audit events queryable alongside gateway logs.

## Consequences

- **Positive:** Gives operators and auditors a single query surface across CI/CD, cluster API, and gateway boundaries.
- **Negative:** Short showcase retention is not sufficient for multi-year regulatory retention without an external WORM archive (tracked separately).
- **Follow-up:** Observability provisioning and audit-trail tests verify structured log emission and correlation-ID propagation.
