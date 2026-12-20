# Capability Tracker

Single source of truth for platform capability status. Source: Antigravity
34-capability blueprint (D1-D8), addendum A1-A6, and Security Master Plan (S1-S6).

## Status vocabulary

| Status | Meaning |
|---|---|
| `not doable` | Not feasible at all, with any approval or spend. Reason stated. Nothing is in this state today. Rows gated only on approval, spend or the no-cloud rule use `in progress` or `built not verified` and name the gate in the findings. |
| `in progress` | Being built; no passing test yet. |
| `built not verified` | Code or config merged; capability tests not yet written or not yet passing. |
| `completed` | Capability tests ran and passed, with a link to the run as evidence. |

A capability moves to `completed` only with a CI run link in the Evidence column.
Test kinds: **WF** workflow, **HELM** helm install + `helm test` in kind CI,
**SEC** security (tool-grant denial, no unapproved release, policy, image/SBOM).

## Ranking

Score = demo value for Hold Desk (D) + the four goals: tiered path to production (T),
agentic platform (A), Helm deployment (H), observability (O). Rank 1 builds first.

| Rank | ID | Capability | Goals | Tests | Status | Evidence / notes |
|---|---|---|---|---|---|---|
| 1 | 3.3 | Unified promotion + tiered sign-off gates (gate logic) | T,D | WF,SEC | completed | https://github.com/Platform-all-the-things/governance-org/actions/runs/50587950241 (job promotion-e2e): rc to staging to production walk and 10 refusals (wrong digest, digest that skipped staging, forged provenance, failed evals, missing SBOM, non-rc tag, blank approver, missing compliance sign-off, non-release profile, bad repo name). |
| 1b | 3.3b | Promotion: GitHub environment reviewers and live deploy | T | WF,SEC | built not verified | Environment required-reviewers are repo settings per release repo; live deploy needs a cluster. Needs a real release repo run. |
| 2 | 3.1 | Reproducible per-architecture image digest, digest-pinned Dockerfiles | T,H | WF,SEC | completed | release-hold-desk-backend PR 8: built twice per architecture, digests identical (x86_64 sha256:7d57a17d..., aarch64 sha256:e59fb3f9...); FROM without digest or with latest refused (4 tests). |
| 2b | 3.1b | Multi-arch manifest publish to GHCR | T,H | WF | in progress | Needs KB's approval card for GHCR publish. Until then nothing is pushed and the manifest-list digest cannot be asserted. **Gate:** KB approval card for GHCR publish; feasible once approved. |
| 3 | 4.5 / S3.1 | 3-tier kill switch (single instance) | A,D | WF,SEC | completed | Backend PR 5, green run https://github.com/Platform-all-the-things/release-hold-desk-backend/actions/runs/50588257784. Negatives: no identity 401, wrong group 403, release refused at tier 1, recommend refused at tier 2, all refused at tier 3, invalid initial tier fails closed, effect under 1s over HTTP, audited and counted. |
| 3b | 4.5b | Kill switch shared across replicas and timing in kind | A | HELM,WF | in progress | State is per pod memory. Moves to shared Postgres when the backend uses it. |
| 4 | S1.3 + S2.1 + S2.2 | Data classification, MCP field filtering, User∩Agent intersection (tool server) | A,D | SEC | completed | MCP PR 4 and backend PR 6, green runs (https://github.com/Platform-all-the-things/release-hold-desk-mcp/pull/4). Negatives: role x agent matrix, unknown role/agent/missing headers return nothing, unlabelled field dropped and reported, every ERP seed field labelled. |
| 4b | S2.2b | Backend-to-tool-server clearance end to end (real services) | A,D | WF | completed | Registry PR 4, green run https://github.com/Platform-all-the-things/release-platform-registry/actions/runs/50591455879 (job evals): mock ERP, tool server and backend run together; a caller with no role is refused (gate fails), approver role gets data. |
| 5 | 1.3 | Backend reads tools from `skill.yaml`; skill sync with checksum | A,D | WF | completed | Registry PR 3 (context plan validated against grant), backend PR 7, deploy PR 5, all green. Backend tests (https://github.com/Platform-all-the-things/release-hold-desk-backend/pull/7): ungranted tool never called, call budget enforced, bad reference refused, tampered prompt refused at load, agent escalates when its skill is invalid. |
| 5b | 1.3b | Skill manifests mounted and loaded on kind | H,A | HELM | in progress | Chart renders `<stage>.json` into the skills ConfigMap (guard check green). A kind install with LLM=1 is not run yet. |
| 6 | 2.4 | PR golden-set eval gate (stub agent, real services) | A,D | WF | completed | Registry PR 4, green run https://github.com/Platform-all-the-things/release-platform-registry/actions/runs/50591455879. Eight golden holds pass; refused: a wrong expectation fails the gate, a caller with no role fails it. |
| 6b | 2.4b | Eval gate against a live model through LiteLLM | A | WF | built not verified | Needs a model key in CI and approved token spend. The gate script takes any backend URL, so it runs unchanged once that exists. **Gate:** model key in CI and approved token spend; the gate script is built and takes any backend URL. |
| 7 | 6.1 | OTel spans + holddesk_* metrics | O,D | WF | in progress | |
| 8 | 6.2 | Correlation-id audit trail | O,A,D | WF,SEC | in progress | |
| 9 | 4.3 / S4.1 | Default-deny NetworkPolicy + admission policy | A,H | HELM,SEC | completed | Network: network-baseline kind test (pull/14 job network-baseline). Admission: Gatekeeper 3.24.0 enforcing the image Rego on labelled namespaces, https://github.com/Platform-all-the-things/foundation-cluster/actions/runs/50597980318 success (job gatekeeper-admission): allowed pod admitted; foreign registry, tag-only, `:latest`, untagged and foreign init container denied by the webhook; unlabelled namespace untouched. Rego image policy also checked in CI by conftest (10b). |
| 10 | 3.2 / S4.3 | cosign signing, SBOM, AI-BOM | T,H | SEC | completed | https://github.com/Platform-all-the-things/release-hold-desk-backend/pull/9/checks (job sign-attest-verify): backend image built into a local registry, CycloneDX SBOM (syft 1.42.0), cosign 2.5.3 key-based sign, SBOM and AI-BOM attestations; verification passes; refused: unsigned image, other key, missing SBOM or AI-BOM attestation, wrong attestation type. Attested AI-BOM equals the file. Keyless OIDC and GHCR publish are row 10e. |
| 10a | 3.2a | AI-BOM (CycloneDX ML-BOM): models, skill packs and prompts with checksums, MCP tools, eval datasets, per release | T,H | SEC | completed | https://github.com/Platform-all-the-things/release-hold-desk-deploy/actions/runs/50598414997 (job ai-bom): CycloneDX 1.6 AI-BOM with model route, skill prompts + sha256, golden eval datasets, MCP tool grants (read/writes). 9 unit tests with negatives: missing model, missing skill, tampered hash, prompt changed without manifest, tool outside catalogue, changed dataset, stale BOM. Signing and attesting it is row 10. |
| 10b | 3.2b | Rego policy: allowed image registries and digest-pinned images only | A,H | SEC | completed | https://github.com/Platform-all-the-things/foundation-cluster/actions/runs/50595266441 (job `image-policy`) (conftest 0.62.0, local and staging renders of own charts and the agent layer). 11 Rego unit tests; negatives: foreign registry, `:latest`, tag-only (digest policy), missing allowlist fails closed. Admission-time enforcement on kind is rows 9 and 10c. |
| 10c | 3.2c | Admission verification of cosign signatures and attestations (SLSA provenance, SBOM, AI-BOM) | A,H | SEC | in progress | Admission half done (image source and digest pin, see row 9). Open: cosign signature and SLSA/SBOM/AI-BOM attestation verification, which needs signed artifacts (row 10, GHCR card 2b). |
| 10d | 3.2d | Deny unsigned or unattested packages and charts (admission and promotion gate) | A,H | SEC | in progress | Verify-time refusals of unsigned or unattested images are proven (row 10). Admission-time enforcement of signatures (Gatekeeper external data or Kyverno verifyImages) and chart verification at promotion are open. |
| 10e | 3.2e | Keyless cosign signing with GitHub OIDC and publish to GHCR | T,H | SEC | in progress | **Gate:** GHCR publish decision card (row 2b). Key-based flow is done in row 10; keyless swaps the key for the workflow identity and pins the verify identity. |
| 11 | 8.1 | Signed umbrella chart | H,T | HELM | in progress | |
| 12 | ADR | Stage + ADR renames (SEC-ADR-n), D-1..D-6 as ADRs | T | WF | in progress | Docs lint test. |
| 13 | AGENT-PG | Agent layer on shared Postgres | A,H | HELM,WF | built not verified | HELM level green: kind install of shared Postgres + kagent 0.10.7 + agentgateway + agentregistry, helm test passes, declarative agent Ready, agent with missing model not Ready (https://github.com/Platform-all-the-things/foundation-cluster/actions/runs/50590087954, job agent-layer-kind). Shared Postgres kind install amd64+arm64 green (run 50589025205). Missing: WF level (Hold Desk recommend flow through kagent via agent-bridge) and a SEC tool-grant denial on kind. |
| 13a | AGENT-PG-MANAGED | Managed Postgres mode and production guard (render level) | H,T | HELM | completed | foundation-cluster PR 6, green run https://github.com/Platform-all-the-things/foundation-cluster/actions/runs/50589025205. Negatives: production with in-cluster refused, external without sslmode, without host, without admin or credentials secret, unknown mode; external renders no StatefulSet and requires TLS; render matrix across local/gke/aks/eks x 3 envs; kind install amd64+arm64. |
| 13c | AGENT-PG-CLOUD | Real Cloud SQL / Azure Database / RDS connection | H | WF | built not verified | Needs a paid cloud database. Plan-only until capability testing is complete and spend is approved. **Gate:** paid managed database; external mode is built and CI-tested, only the live cloud run is gated by the no-cloud rule. |
| 13b | AGENT-TIERS | kagent pinned per tier: 0.10.7 local/test, 1.1.0 + Substrate production target | A,H | HELM,WF | built not verified | Both pin sets verified in CI (PR 8). kagent 1.0+ needs Agent Substrate (K8s 1.36+, kernel 6.7+): cannot run in kind. Production path stays untested until a cloud exists. |
| 14 | 1.1 | Golden-path scaffolding, unvendor platform-service | H | HELM | in progress | |
| 15 | 1.2 | Auto-deployed dev tier + PR previews | T,H | WF | in progress | Needs a cloud cluster (spend). kind-in-CI substitute tracked under 8.1. **Gate:** cloud cluster spend; kind-in-CI substitute under 8.1. |
| 16 | 5.2 | ESO + endpoint registry | H | HELM | in progress | Local-provider SecretStore in kind. |
| 17 | 6.3 | Control tower dashboards (provisioning test) | O | WF | completed | foundation-observability PR 5 (Antigravity), green run https://github.com/Platform-all-the-things/foundation-observability/actions/runs/50589097879. Reviewed by Claude: good and bad dashboards provisioned in real Grafana containers, bad one refused. |
| 18 | 6.4 | FinOps callbacks, spend caps | O | WF | in progress | |
| 19 | 2.1 | Contract diff (oasdiff, MCP schema) | T | WF | completed | https://github.com/Platform-all-the-things/release-erp-mock/pull/5/checks (job openapi-contract-diff): oasdiff blocks breaking changes, allows additive ones; negatives in scripts/contract-diff-test.sh. MCP schema diff not covered. |
| 20 | 2.2 | Seed reset API, versioned seed packs | D | WF | completed | release-erp-mock PR 4 (Antigravity), green run https://github.com/Platform-all-the-things/release-erp-mock/actions/runs/50588739515. Reset restores mutated holds, switches packs v1 to v2 to v1, unknown pack refused, admin API off unless ENABLE_ADMIN. |
| 21 | 2.3 | Playwright / k6 jobs | D | WF | completed | release-hold-desk-frontend PR 4 Playwright + axe a11y (https://github.com/Platform-all-the-things/release-hold-desk-frontend/actions/runs/50589471930) and PR 3 k6 incl. a threshold-breach script that must fail (https://github.com/Platform-all-the-things/release-hold-desk-frontend/actions/runs/50589132532). Antigravity, reviewed by Claude. |
| 22 | S3.2 / A4 | Prompt-injection defense, tool vetting | A | SEC | in progress | |
| 23 | S3.3 / A3 | Threat-model PR gate | A,T | WF | completed | https://github.com/Platform-all-the-things/governance-org/pull/14/checks (jobs threat-model-gate-ci, tests): STRIDE and OWASP LLM/agentic checklist gate on PRs with negatives (e2e script and unit tests). |
| 24 | 3.4 / S4.4 | CVE scan in CI | T | SEC | completed | https://github.com/Platform-all-the-things/release-erp-mock/pull/6/checks, https://github.com/Platform-all-the-things/release-hold-desk-frontend/pull/5/checks, https://github.com/Platform-all-the-things/foundation-ui/pull/3/checks (job trivy-critical-gate): CRITICAL fails the build, HIGH reported; ignore file needs reason and expiry (negatives in scripts/trivy-scan-test.sh). Backend, mcp, deploy repos not yet wired; SLA tracking later. |
| 25 | 4.2 / S1.2 | SPIFFE identity + RFC 8693 exchange | A | SEC | in progress | |
| 26 | 4.4 / S5.1 | Live inventory + drift | A,O | WF | completed | https://github.com/Platform-all-the-things/foundation-observability/pull/7/checks (job inventory-drift-exporter): drift exporter chart with negative tests. |
| 27 | 1.4 | Backstage-style portal: catalog + scaffolder in kind | D | WF | completed | foundation-cluster PR 9 (Antigravity), green run https://github.com/Platform-all-the-things/foundation-cluster/actions/runs/50590405799. Chart installs on kind, catalog entities served, scaffolder dry-run refuses bad repo names, profile mismatch and :latest. Note: a small stand-in server, not the upstream Backstage image (see 27b). |
| 27b | 1.4b | Upstream Backstage image instead of the stand-in | D | HELM | in progress | Needs a pinned multi-arch Backstage image and its database; stand-in covers the contract meanwhile. |
| 28 | A1 | Version-skew BOM check | H | WF | completed | https://github.com/Platform-all-the-things/foundation-cluster/pull/11/checks (job bom-skew-check): pinned platform BOM, skew gate fails on unpinned chart or tier skew (tests/bom). |
| 29 | 7.3 | Alertmanager routing + runbooks | O | WF | completed | https://github.com/Platform-all-the-things/foundation-observability/pull/6/checks (job alertmanager-and-runbooks): routing chart, every alert links a runbook. Real notification delivery not tested. |
| 30 | 8.3 / S6.2 | Auditor evidence pack | T | WF | completed | https://github.com/Platform-all-the-things/governance-org/pull/11/checks (job auditor-evidence-pack): export, verify, tamper negatives. Reviewed by c2pigisme. |
| 31 | 2.5 / S5.3 | Isolated red-team suite | A | SEC | completed | https://github.com/Platform-all-the-things/release-erp-mock/pull/7/checks (job isolated-redteam-suite): isolated compose suite against ERP API and mock MCP surface. Does not yet attack the real MCP server or agent. |
| 32 | 8.4 | Branding (runtime /config.json theming) and break-glass SOP | D | WF | completed | release-hold-desk-frontend PR 2 (Antigravity), green run https://github.com/Platform-all-the-things/release-hold-desk-frontend/actions/runs/50588943731: runtime theme switch, bad theme refused, production mock/actor flags refused. SOP in docs/branding-and-break-glass.md. |
| 33 | 7.2 | HPA/KEDA, failover drills | H | HELM | completed | https://github.com/Platform-all-the-things/foundation-cluster/pull/16/checks (job hpa-failover-kind): HPA values, scale-up under load and degrade-to-manual failover drill on kind. KEDA not covered. |
| 34 | 5.4 / S2.3 | PII redaction | A | SEC | in progress | |
| 35 | A2 | Async workflow layer | A | WF | in progress | |
| 36 | A5, A6 / S1.4 | Key lifecycle, JML | A | SEC | in progress | |
| 37 | 4.1 / S1.1 | SSO + split CODEOWNERS | A | SEC | in progress | Edge IdP undecided. CODEOWNERS split is doable; track separately. **Gate:** edge IdP decision; CODEOWNERS split can proceed now. |
| 38 | 7.1 / S4.2 | Gateway TLS, WAF, private egress | H | HELM | completed | https://github.com/Platform-all-the-things/foundation-cluster/pull/15/checks (job gateway-tls-kind): Gateway API CRDs, cert-manager self-signed TLS, HTTPRoute, negative tests on kind. WAF and private egress are row 38b. |
| 38b | 7.1b | WAF and private egress / private link | H | HELM | in progress | **Gate:** needs a cloud (no-cloud rule); plan-only validation first. |
| 39 | 5.1 | IaC managed Postgres / storage | H | WF | built not verified | https://github.com/Platform-all-the-things/foundation-cluster/pull/13/checks (job opentofu-plan-only): OpenTofu managed-Postgres and storage modules with policy tests, no credentials, no apply. **Gate:** paid cloud for a real plan/apply (no-cloud rule). |
| 40 | 5.3 | Real ERP adapter | D | WF | in progress | Needs a client ERP sandbox. Adapter contract against erp-mock is doable. **Gate:** client ERP sandbox; adapter contract against erp-mock first. |
| 41 | 7.4 | PITR / Velero / restore drill | H | WF | in progress | Needs cloud storage and managed DB. **Gate:** cloud storage and managed DB. |
| 42 | 8.2 / S6.1 | WORM + SIEM export | T | SEC | in progress | Needs client-owned WORM storage. **Gate:** client-owned WORM storage. |

## Rules for moving status

1. Capability tests live in the owning repo and run in CI (HELM tests in kind).
2. `completed` requires a green CI run URL in Evidence.
3. Every status change is recorded in the same PR that changes this file.
4. Rows gated on approval, spend or the no-cloud rule stay `in progress` or `built not verified` with the gate named; the gated run happens once the gate lifts.
