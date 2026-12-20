# Threat Model Checklist (STRIDE + OWASP LLM/Agentic)

Copy this template to `docs/threat-models/<change-id>.md` whenever a pull request adds or
modifies a write tool in `tools.yaml`, adds a write `ToolGrant` (or grants a write tool to a
skill), or introduces/enables a new stage.

Every checkbox must be completed (`[x]`) with concrete, non-placeholder mitigations, and the
Security CODEOWNER review marker must be marked `approved` before merge.

## Metadata

- Change-ID: `<pr-or-change-id>`
- Scope: `<repo and component>`
- Trigger: `<write-tool | write-tool-grant | new-stage>`
- Author: `<author-handle>`
- Security-CODEOWNER-Review: `@Platform-all-the-things/security` (status: pending)

## STRIDE Analysis

- [ ] **Spoofing**: `<Describe identity verification, OIDC/SPIFFE enforcement, and header-spoofing prevention>`
- [ ] **Tampering**: `<Describe integrity controls, schema validation, prompt/manifest digest pinning, and immutable inputs>`
- [ ] **Repudiation**: `<Describe correlation-id audit trail, actor/approver attribution, and hash-only structured logging>`
- [ ] **Information Disclosure**: `<Describe data-classification tiering, User intersect Agent clearance, and field masking>`
- [ ] **Denial of Service**: `<Describe tool-call budgets, rate/spend caps, timeouts, and blast-radius bounds>`
- [ ] **Elevation of Privilege**: `<Describe least-privilege ToolGrant scope, human approval gate, and kill-switch enforcement>`

## OWASP LLM and Agentic Analysis

- [ ] **LLM01 Prompt Injection**: `<Describe untrusted-input isolation, sanitization, and deterministic non-LLM enforcement>`
- [ ] **LLM02 Sensitive Information Disclosure**: `<Describe fail-closed field filtering and prevention of restricted data entering model context>`
- [ ] **LLM06 Excessive Agency**: `<Describe write-tool separation, human-in-the-loop approval requirement, and revocable grants>`
- [ ] **LLM07 System Prompt Integrity**: `<Describe versioned prompt storage, checksum verification, and refusal of tampered prompts>`
- [ ] **ASI01 Agentic Goal Hijack and Tool Misuse**: `<Describe bounded tool schemas, maxToolCalls guardrails, and tier 1-3 kill-switch hooks>`
- [ ] **ASI02 Identity and Confused-Deputy Prevention**: `<Describe delegated actor propagation (sub + act), region ABAC, and cross-tenant isolation>`

## Security CODEOWNER Sign-Off

- [ ] Security CODEOWNER review (`@Platform-all-the-things/security`): `<Reviewer approval note and verification summary>`
