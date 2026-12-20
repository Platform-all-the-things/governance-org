# SEC-ADR-1: Tenant Isolation and Region-Scoped ABAC

- **ID:** SEC-ADR-1
- **Former Gate:** D-1
- **Date:** 2026-12-20
- **Owner:** platform-security

## Status

Accepted

## Context

Hold Desk runs across multiple lifecycle environments (`dev`, `staging`, `prod`, `redteam`) and serves fictional ERP records partitioned by region (`EMEA`, `APAC`, `AMER`). Operating dedicated Kubernetes clusters per tenant or region is unnecessary for the public showcase, yet weak boundaries would allow cross-environment or cross-region data leakage during agent tool execution.

## Decision

1. Run the showcase on a single Kubernetes cluster with strict namespace isolation (`dev`, `staging`, `prod`, `redteam`), enforced by Pod Security Standards (`restricted`) and default-deny `NetworkPolicy` baselines.
2. Enforce region-scoped Attribute-Based Access Control (`EMEA`, `APAC`, `AMER`) on ERP and MCP tool queries using the `customer.region` scope attribute rather than relying on prompt instructions.
3. Document that regulated production deployments for real customers require dedicated clusters per tenant in addition to namespace and ABAC boundaries.

## Consequences

- **Positive:** Keeps showcase infrastructure reproducible on local `kind` clusters with zero cloud spend while proving namespace, network, and ABAC isolation controls in CI.
- **Negative:** Shared control-plane blast radius on a single cluster is not equivalent to hard multi-cluster tenant isolation.
- **Follow-up:** Cross-region denial tests remain mandatory in the MCP clearance matrix and isolated red-team suite.
