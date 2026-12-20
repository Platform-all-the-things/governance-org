# governance-org

The rules for the Platform-all-the-things organisation, kept as code: repository profiles and rulesets,
team definitions, repo presets, naming and vocabulary lints.

This is a public showcase. Everything here uses fictional data. Both approver accounts used in demos belong
to one person, so the demos prove ruleset mechanics (approval per team, author excluded), not independent review.

## Contents

| Path | Purpose |
|---|---|
| `lint/forbidden_terms.py` | Fails if a blocked term appears in file names or contents. The list is stored as hashes. |
| `lint/check_repo_name.py` | Checks a repository name against the naming grammar. |
| `lint/check_licence.py` | Checks that a repository carries the Apache-2.0 licence file. |
| `lint/baseline_scan.py` | Looks for secret-shaped strings and the demo canary pattern. |
| `config/forbidden-terms.sha256` | SHA-256 hashes of blocked terms, one per line. |
| `lint/helm_policy.py` | Policy checks for Helm charts: chart metadata grammar and ownership, plus org labels, digest pinning, security context and load-balancer rules on rendered manifests. Used by `tools/helm_render_matrix.sh` and the reusable chart workflows. |
| `tools/helm_render_matrix.sh` | Lints, renders, schema-validates (kubeconform) and policy-checks every chart in a caller repo against every cloud adapter (local, GKE, AKS, EKS) and environment. Called by `.github/workflows/helm-chart-ci.yml`. |
| `.github/workflows/helm-chart-ci.yml` | Reusable workflow (`workflow_call`) any chart repo includes for its chart CI: render matrix, then install on a kind cluster and `helm test`. |
| `.github/workflows/helm-chart-publish.yml` | Reusable workflow that packages every chart as an OCI artifact, pushes it to GHCR on a `v<major>.<minor>.<patch>` tag, and attests build provenance. |
| `lint/adr_lint.py` | Lints `docs/adr/` for unique `SEC-ADR-n`/`ADR-n` IDs and required Status, Context, Decision, and Consequences sections. |
| `docs/adr/` | Security Architecture Decision Records (`SEC-ADR-1` to `SEC-ADR-6`, renamed from gates `D-1` to `D-6`). |
| `tests/` | Unit tests for the lints. |

## Naming grammar

`<profile>-<subject>[-<function>]`, lowercase kebab-case, at most four segments.
Profiles: `release`, `foundation`, `tooling`, `governance`, `sandbox`.
Release subjects: `platform-<area>`, `app-<function>`, `client-<client>-<function>`.

## Running the checks

```bash
python3 -m unittest discover -s tests
python3 lint/forbidden_terms.py .
python3 lint/baseline_scan.py .
python3 lint/check_licence.py .
python3 lint/check_repo_name.py release-app-triage
```

## Licences

Code: Apache-2.0 (`LICENSE`). Documentation: CC BY 4.0 (`LICENSE-DOCS.md`).
