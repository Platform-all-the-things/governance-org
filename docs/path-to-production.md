# Path to production

> **No staffed production approver yet.** The `compliance` team has no members, so nothing can be approved into `production` today. An environment whose required-reviewer team is empty cannot be approved, so a production run would wait and never proceed. Staff the team before using `promote-production`.
>
> **This change alters no live settings.** It adds files only. It does not change any ruleset, create or modify any GitHub environment, publish to a registry, or spend cloud money. The environment and ruleset steps below are for a person to do, one repository at a time, after review.

The rules live in [`config/profiles.yaml`](../config/profiles.yaml). The repository name prefix selects the profile. The reusable workflows read that file, so a rule changes in one place.

## The path

```
local  ->  release candidate  ->  staging  ->  production
(kind)     rc-<version>-<n>      environment    environment
           on rc/<version>       staging        production
```

1. **Local.** The same charts deploy to a local kind cluster (see `foundation-cluster`). No gate beyond the merge rules for the profile.
2. **Merge.** A change merges to the default branch under the profile's merge rules (table below).
3. **Release candidate (`promote-rc`).** Cut `rc/<version>` from the default branch and tag a commit on it `rc-<version>-<n>`. The workflow checks the tag against the branch, runs `baseline-scan`, `tests`, `contract-check` and `evals`, creates a build provenance attestation, stamps it into the evidence manifest, runs the evidence check for the `rc` stage, and keeps the manifest as an artifact. Nothing is published to a registry (`publish: false` is the default).
4. **Staging (`promote-staging`).** Runs in the `staging` environment. Reviewers from `quality-assurance` approve it, which is the test and QA sign-off. The workflow records the approver in the manifest, runs the `staging` evidence check, renders and lints the Helm chart (dry run by default), and records that this digest passed staging.
5. **Production (`promote-production`).** Runs in the `production` environment. Reviewers from `compliance` approve it. The workflow refuses to run unless the manifest shows the same image digest passed staging, runs the `production` evidence check, and renders and lints the chart (dry run by default).

Live Helm deployment is not wired in: with `dry_run: false` the deploy step fails with a message. It needs cluster credentials through federated identity, which belong with the cloud adapter in `foundation-cluster`.

## Profile gates

| Profile | Approvals | Required checks | Release |
|---|---|---|---|
| `release-` | 2, code owners, stale approvals dismissed | baseline-scan, tests, contract-check, evals | RC, then staging (test + QA), then production (compliance) |
| `foundation-` | 2, code owners, stale approvals dismissed | baseline-scan, tests, iac-validate | Tag |
| `tooling-` | 1, code owners | baseline-scan, tests | None |
| `governance-` | 2, code owners, stale approvals dismissed (a preset-only repository request may use 1 behind a guard) | baseline-scan, plan-review | None |
| `sandbox-` | 0 (a pull request is still required) | baseline-scan | None. Nothing is promoted in place |

Every profile also has the spine: signed commits, pull request required, squash-only linear history, no force push, no branch deletion, branch up to date, one bypass (the provisioning identity).

### Sign-off mode (`release-` only)

`signoff_mode` in `profiles.yaml` has two values:

- `at-release` (default): test and QA sign off on the release candidate at staging.
- `at-every-merge`: test and QA sign off on every merge. Their sign-off is then required in the evidence at the `rc` stage, and staging does not ask for it again.

Compliance is always required at production, and the production check always needs the test and QA sign-offs on record. Changing the mode is a change to `profiles.yaml` and goes through governance review.

## Evidence

The evidence manifest ([schema](../schemas/evidence-manifest.schema.json)) is one JSON file per release candidate. [`tools/evidence_check.py`](../tools/evidence_check.py) fails on any missing or malformed field for the stage:

| Field | rc | staging | production |
|---|---|---|---|
| `schema_version`, `repo`, `profile`, `version`, `rc_tag`, `commit`, `image_digest` | yes | yes | yes |
| `sbom`, `ai_bom` (path and sha256) | yes | yes | yes |
| `provenance` (attestation id, subject digest equal to the image digest) | yes | yes | yes |
| `ai_provenance` (declared, model, scope, review) | yes | yes | yes |
| `eval_results` (suite, pass rate at or above threshold, passed) | yes | yes | yes |
| `signoffs.test`, `signoffs.qa` | `at-every-merge` | `at-release` | yes |
| `signoffs.compliance` | | | yes |
| `staging` (passed, same digest, run id) | | | yes |

The build produces the manifest and the SBOM, AI-BOM and eval results. The workflows add provenance, sign-offs and the staging record.

Attestations on a public repository are written to a public transparency log, which exposes build metadata and approver identities.

## Per-repository setup (done by a person, per repository)

Do this in each `release-` repository that will use the workflows. This repository does none of it.

1. **Environments.** Create `staging` and `production` (exact names).
2. **Reviewers.** `staging`: required reviewers = team `quality-assurance`. `production`: required reviewers = team `compliance`. On both, turn on **prevent self-review**. Staff `compliance` first (see the callout above).
3. **Deployment branch policy.** Both environments: selected branches or tags only, with the pattern `rc/*` as set in `profiles.yaml`, plus the `rc-*` tags the workflow runs on.
4. **Ruleset.** Apply the `release` profile merge rules and require the four checks. Required status checks must be reported by the workflow, or merges block.
5. **Caller workflows.** Add three small workflows that call `promote-rc`, `promote-staging` and `promote-production` by full commit id (`uses: Platform-all-the-things/governance-org/.github/workflows/promote-rc.yml@<commit>`), passing `governance_ref` with that same commit. Do not use `pull_request_target`.
6. **Permissions.** Callers grant `id-token: write` and `attestations: write` for `promote-rc`, and `actions: read` for staging and production (to read approvals and fetch artifacts).

## What this does not cover

- Real reviewer wait times, or independent review while both demo approver accounts belong to one person.
- Required workflows are not available on the free plan, so each repository calls these workflows itself; nothing forces it to.
- Protection of gate files is parked (decision D3).
- Live deployment, registry publishing and cloud credentials.
