# SEC-ADR-6: Four-Tier Data Classification and Deterministic PDP

- **ID:** SEC-ADR-6
- **Former Gate:** D-6
- **Date:** 2026-12-20
- **Owner:** platform-security

## Status

Accepted

## Context

AI agents invoking ERP tools can become confused deputies if authorization or field-level redaction is delegated to LLM prompts. Prompt instructions are probabilistic and vulnerable to injection via untrusted fields such as `hold.notes`.

## Decision

1. Maintain a single four-tier field classification catalog (`public`, `internal`, `confidential`, `restricted`) in `release-platform-registry/data-classification.yaml`, validated by a fail-closed CI lint (`validate.py`) so no unclassified ERP field can ship.
2. Enforce deterministic policy outside the model at the MCP Policy Enforcement Point (`release-hold-desk-mcp`) using the intersection rule:
   `Effective Access = User Entitlements ∩ Agent Max Clearance ∩ Data Classification Policy`.
3. Filter rows and mask unauthorized or unlabelled fields before tool responses enter the LLM context, returning generic `403` responses on denied calls and tagging `hold.notes` as untrusted input requiring sanitization.

## Consequences

- **Positive:** Eliminates reliance on prompt-based access control and prevents confused-deputy data exfiltration even under prompt injection.
- **Negative:** Every new ERP entity field must be classified in `data-classification.yaml` before it becomes visible to agents, adding a deliberate schema-governance step.
- **Follow-up:** Role-by-agent clearance matrix tests and prompt-injection sanitization guards run in CI on every PR.
