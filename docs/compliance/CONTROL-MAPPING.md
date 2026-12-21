# Compliance control mapping (draft)

Status: DRAFT for a compliance owner to review. It maps what the platform does today to common control themes and points at the evidence (tracker row, test or workflow). It is not an attestation: a mapping row says "this capability supports the theme", not "the control is met". Framework references are to SOC 2 Trust Services Criteria (CC) and ISO/IEC 27001:2022 Annex A; verify each reference against the client's own control set before use.

Evidence rows are in [`docs/capabilities/CAPABILITIES.md`](../capabilities/CAPABILITIES.md). "Gap" names what is not covered yet.

| Theme | SOC 2 | ISO 27001:2022 | What supports it | Evidence | Gap |
|---|---|---|---|---|---|
| Logical access: who may approve a release | CC6.1, CC6.3 | A.5.15, A.5.18, A.8.2 | Approver group, allowlist and gateway shared secret; refusals are audited; the model cannot release alone | rows 64 (SA-1), 3, 4; backend `test/authz.test.mjs` | Group membership is managed in the identity provider, outside this repo |
| Least privilege for agents and tools | CC6.1, CC6.3 | A.5.15, A.8.3 | User-and-agent intersection, MCP field filtering, tool grants in `skill.yaml`, no release tool on the MCP server | rows 4, 5, 13 | Per-agent identity (SPIFFE token exchange) open: row 25b |
| Audit trail integrity and retention | CC7.2, CC7.3 | A.8.15 | Hash-chained audit entries, verified at startup, shared Postgres store, fail-closed (no stored record, no release), full export with per-chain verification, retention setting | rows 65, 66 (SA-2, SA-2b), SA-5 | Write-once object storage for exports is not wired (cloud) |
| Network segmentation and boundary protection | CC6.6 | A.8.20, A.8.22 | Default-deny NetworkPolicy, per-flow allows for Hold Desk, no external egress unless CIDRs are listed, admission policy | rows 9, SA-4 | Live load-balancer/WAF check is cloud-gated (row 38c) |
| Data residency and provider region | CC6.7, P6.x (if privacy criteria apply) | A.5.23, A.5.34 | `compliance-profile.yaml` residency allowlist for adapters and IaC; data-region rule for the model provider (nothing allowed until a region is verified) | foundation-cluster `compliance/check_data_region.py`; deploy `policy/data-region.yaml`, SA-4 | Provider region must be verified by the operator; the checker cannot prove where a provider processes data |
| Change management and review | CC8.1 | A.8.32, A.5.8 | Squash-only merges, required checks, branches up to date, split CODEOWNERS, promotion by PR with tier gates | rows 1, 37; org ruleset `baseline-spine` | Signed commits not yet required: SA-7; real CODEOWNERS is applied locally (TD-8) |
| Secure development and testing | CC8.1, CC7.1 | A.8.25, A.8.28, A.8.29 | CI on every PR, negative tests, golden-set evals, secret scan and static analysis | rows 6, 67, 68 (SA-3, SA-3b) | Semgrep is off in 5 repos until findings are triaged (SA-3c, TD-9) |
| Supply chain and artifact integrity | CC7.1, CC8.1 | A.5.21, A.8.30 | Digest-pinned images and actions, reproducible builds, cosign signing, SBOM and AI-BOM attestations, admission checks | rows 2, 10, 10a-10d | GHCR chart signing and public publishing wait for approval (rows 10e, 11, TD-4) |
| Secrets management | CC6.1 | A.8.24, A.5.17 | Secrets only by reference (ESO, existing Secrets), gitleaks in CI, no keys in repos | rows 16, 67 | Secret rotation process is operational |
| Availability and recovery | A1.2, A1.3 | A.8.13, A.8.14, A.5.30 | Workload resilience, restore tests on kind, multi-zone and RTO/RPO variables (plan-only) | rows 41, 58 | Live restore and failover are cloud-gated (41b, 58b) |
| Monitoring and incident response | CC7.2, CC7.3, CC7.4 | A.8.16, A.5.24 | OTLP telemetry, dashboards as code, alert rules with tests, kill switch (3 tiers) | rows 3, 7, 8, observability repo | On-call and incident process are organisational |
| Privacy of personal data | P3.x, P4.x (if in scope) | A.5.34, A.8.11 | PII redaction in logs, spans and audit entries; prompt-injection guard | backend `test/pii.test.mjs`, `test/prompt-guard.test.mjs` | Data subject processes are organisational |

## How to use this

1. A compliance owner picks the client's framework and confirms each reference.
2. Every "Gap" becomes a tracker row or a tech-debt entry; none is closed by wording.
3. When a row's evidence changes, update this table in the same PR.
