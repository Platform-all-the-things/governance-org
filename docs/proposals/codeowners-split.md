# Proposal: Split CODEOWNERS by Discipline Team (Row 4.1 Doable Slice)

> **Status:** Proposed (enforced by lint on proposal spec only; real `.github/CODEOWNERS` files and
> GitHub organization team membership are intentionally unchanged until edge IdP / team provisioning
> under row 4.1 / S1.1 is approved).

## 1. Problem Statement

Today, every repository across `Platform-all-the-things` routes all code-owner approvals through a
single team (`@Platform-all-the-things/platform-foundation`), and `governance-org` does not yet carry
a split ownership map. As the Hold Desk showcase grows across UI, backend APIs, MCP/agentic skills,
and cluster infrastructure, a single catch-all team creates two risks:

1. **Review bottleneck:** Frontend, backend, and AI/agentic changes all queue behind one team.
2. **Diluted security boundary:** Changes to `policy/`, `tools.yaml`, `data-classification.yaml`, and
   `.github/workflows/` are not explicitly distinguished from routine feature work.

## 2. Target Discipline Teams

All ownership rules use GitHub team handles under `@Platform-all-the-things/` (never individual user
handles):

| Team Handle | Scope of Ownership |
|---|---|
| `@Platform-all-the-things/frontend` | Design system (`foundation-ui`), Hold Desk frontend (`release-hold-desk-frontend`), Playwright E2E and accessibility checks. |
| `@Platform-all-the-things/backend` | Hold Desk backend (`release-hold-desk-backend`), mock ERP (`release-erp-mock`), REST/OpenAPI contracts. |
| `@Platform-all-the-things/ai-engineering` | MCP tool server (`release-hold-desk-mcp`), prompt/skill registry (`release-platform-registry`), golden-set evals, and agent runtime configs. |
| `@Platform-all-the-things/platform-foundation` | Cluster charts (`foundation-cluster`), observability (`foundation-observability`), deployment overlays (`release-hold-desk-deploy`), shared CI/CD plumbing. |
| `@Platform-all-the-things/security` | Security policies (`policy/`), MCP write-tool catalogues (`tools.yaml`), data classification catalogs (`data-classification.yaml`), CI/CD workflows (`.github/workflows/`), threat models, and governance rules. |

## 3. Mandatory Sensitive-Path Guardrails

GitHub evaluates `CODEOWNERS` using **last-match-wins** semantics. Therefore, every profile template
and repository CODEOWNERS file must place sensitive-path rules **after** the default `*` catch-all
rule so they cannot be shadowed. Every sensitive path must require review from
`@Platform-all-the-things/security` or `@Platform-all-the-things/platform-foundation`:

| Sensitive Path Class | Matched Patterns | Required Reviewers |
|---|---|---|
| `policy` | `/policy/`, `policy/` | `@Platform-all-the-things/security` (and/or `@Platform-all-the-things/platform-foundation`) |
| `tools.yaml` | `tools.yaml`, `**/tools.yaml` | `@Platform-all-the-things/security` (and/or `@Platform-all-the-things/platform-foundation`) |
| `data-classification.yaml` | `data-classification.yaml`, `**/data-classification.yaml` | `@Platform-all-the-things/security` (and/or `@Platform-all-the-things/platform-foundation`) |
| `workflows` | `/.github/workflows/`, `/.github/CODEOWNERS` | `@Platform-all-the-things/security` and/or `@Platform-all-the-things/platform-foundation` |

## 4. Per-Profile CODEOWNERS Coverage

Every repository profile declared in `config/profiles.yaml` (`release`, `foundation`, `tooling`,
`governance`, `sandbox`) has a canonical proposed `CODEOWNERS` baseline in
[`docs/proposals/codeowners-split.yaml`](./codeowners-split.yaml), along with per-repository split
proposals for the 10 active repositories:

- **`release` profile:** Discipline team (`frontend`, `backend`, `ai-engineering`, or `platform-foundation`)
  owns default application code; `security` and `platform-foundation` gate `policy/`, `tools.yaml`,
  `data-classification.yaml`, and `.github/workflows/`.
- **`foundation` profile:** `platform-foundation` (or `frontend` for `foundation-ui`) owns default
  code; `security` and `platform-foundation` gate `policy/`, `tools.yaml`, `data-classification.yaml`,
  and `.github/workflows/`.
- **`tooling` profile:** Discipline team owns internal tools; `security` and `platform-foundation`
  still gate all four sensitive-path classes.
- **`governance` profile:** `platform-foundation` and `security` co-own rules, linters, schemas, and
  reusable workflows.
- **`sandbox` profile:** `platform-foundation` owns prototype defaults while preserving sensitive-path
  review guards on `policy/`, `tools.yaml`, `data-classification.yaml`, and `.github/workflows/`.

## 5. Automated Enforcement

`lint/check_codeowners_split.py` enforces this proposal in CI:

- Verifies every profile in `config/profiles.yaml` has a proposed `CODEOWNERS` definition.
- Verifies all five discipline teams (`frontend`, `backend`, `ai-engineering`, `platform-foundation`,
  `security`) are declared and represented (refusing a single-team monolith or unknown/personal owners).
- Evaluates every CODEOWNERS rule set with GitHub **last-match-wins** resolution and refuses any
  profile or repository where `policy/`, `tools.yaml`, `data-classification.yaml`, or
  `.github/workflows/` lacks `@Platform-all-the-things/security` or
  `@Platform-all-the-things/platform-foundation` review (including shadowed rules).

## 6. Deferred Rollout Steps (Requires Approval)

1. Provision the five GitHub teams (`frontend`, `backend`, `ai-engineering`, `platform-foundation`,
   `security`) via IdP/SCIM once the edge IdP is selected.
2. Open per-repository PRs applying the validated CODEOWNERS files from
   `docs/proposals/codeowners-split.yaml`.
3. Enable `lint/check_codeowners_split.py check-file .github/CODEOWNERS` in each repository's PR CI.
