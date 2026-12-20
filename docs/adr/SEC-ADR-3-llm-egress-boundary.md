# SEC-ADR-3: Single LLM Egress Boundary via LiteLLM

- **ID:** SEC-ADR-3
- **Former Gate:** D-3
- **Date:** 2026-12-20
- **Owner:** platform-ai

## Status

Accepted

## Context

Allowing individual services or agents to call external model providers directly scatters API credentials, prevents uniform token-budget enforcement, and makes it difficult to swap providers or enforce regional residency when moving from showcase to production.

## Decision

1. Route all model inference traffic through LiteLLM as the single egress chokepoint, with provider credentials held only at the gateway layer and never embedded in application code or CI repositories.
2. Enforce virtual-key daily spend caps (showcase default $2 to $5 per day) and emit usage callbacks for FinOps visibility.
3. Keep `in-region-private` configured as a swappable `ModelRoute` so production deployments can switch to private or regional inference endpoints without changing agent code.

## Consequences

- **Positive:** Centralizes credential custody, spend caps, telemetry, and model-route governance behind one auditable boundary.
- **Negative:** LiteLLM becomes a critical dependency on the inference path, requiring health probes and degrade-to-manual fallback when unavailable.
- **Follow-up:** NetworkPolicy baselines restrict egress from backend and agent workloads to the LiteLLM service only.
