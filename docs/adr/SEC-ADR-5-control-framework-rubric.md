# SEC-ADR-5: Control Framework Mapping Rubric

- **ID:** SEC-ADR-5
- **Former Gate:** D-5
- **Date:** 2026-12-20
- **Owner:** platform-governance

## Status

Accepted

## Context

A platform showcase must demonstrate not only that technical controls exist, but also how each control maps to recognized assurance standards. Without an explicit rubric, security capabilities risk being ad-hoc and difficult to package into auditor evidence.

## Decision

1. Map every platform security control and capability test to a unified four-framework showcase rubric: **SOC 2**, **ISO 27001**, **Malaysia PDPA**, and **OWASP LLM / Agentic Top 10**.
2. Require every security control to carry at least one automated negative test proving that the disallowed path is refused, and bundle green CI evidence into the deterministic auditor evidence pack.
3. State clearly that the mapping is a showcase assurance rubric and not a formal third-party certification.

## Consequences

- **Positive:** Aligns engineering CI gates, threat-model PR checks, and evidence-pack exports around one consistent compliance vocabulary.
- **Negative:** Adding a new security capability requires updating its rubric mapping and negative test coverage before it can be marked completed.
- **Follow-up:** Threat-model PR gates and auditor evidence pack schemas reference these frameworks directly.
