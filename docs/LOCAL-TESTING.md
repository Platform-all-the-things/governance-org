# Testing locally

CI runs the same scripts, so anything green in Actions can be reproduced on a laptop. Untested on a Mac by the
authoring session (written from the cloud sandbox and CI logs); fix this file if a step differs.

## Setup (once)
- Docker Desktop (give it about 8 GB RAM for the agent-layer scripts), `kind`, `kubectl`, `helm` 4.3.3 (matches CI),
  Python 3 with `pyyaml==6.0.3`, Node 22, OpenTofu 1.9.1 (IaC checks only).
- Clone from github.com/Platform-all-the-things: foundation-cluster, release-hold-desk-backend, release-hold-desk-deploy,
  client-NAME-config, foundation-observability.

## 1. No cluster needed
| Where | Command | Expect |
|---|---|---|
| foundation-cluster | `scripts/render-matrix.sh` | every chart x cloud x tier lints, renders, passes schema and policy checks |
| foundation-cluster | `python3 scripts/check_compliance.py --provider gke --env production` | `compliance ... ok` |
| foundation-cluster | `scripts/iac-aws-validate.sh`, `scripts/iac-azure-validate.sh` | `iac-aws-validate: ok`, `iac-azure-validate: ok` (plan-only, no credentials) |
| foundation-cluster | `python3 -m unittest tests/admission/test_render_admission.py tests/compliance/test_check_compliance.py tests/classification/test_validate_classification.py` | all pass |
| foundation-cluster | `node --test tests/sts/sts.test.mjs tests/sts/jwks.test.mjs` | all pass |
| release-hold-desk-backend | `npm test` | all pass (101 at last count) |
| client-NAME-config | run the two checkers from `.github/workflows/validate.yml` with `core/` pointing at your foundation-cluster clone | `classification ... ok`, `compliance acme-sea-regulated <provider>/<tier>: ok` |

## 2. On kind (use a fresh cluster per script)
```
kind create cluster --name platform-all-the-things --config kind/kind-config.yaml
scripts/install.sh local
```
Each script prints `ok   ...` lines and ends with its own `... test: ok`. Run one at a time on a fresh cluster:

| Capability | Script |
|---|---|
| gateway per-agent quota (row 55b) | `scripts/test-gateway-quota-kind.sh` (alpha: 200 x5 then 429, beta served) |
| SPIFFE identity and token exchange (25a-c) | `scripts/test-spiffe-kind.sh` |
| agent tool-grant denial (13d) | `scripts/test-agent-grant-kind.sh` |
| agent layer install (kagent, agentgateway, Postgres) | `scripts/agent-layer-kind-test.sh` |
| admission: default-deny, Gatekeeper, cosign | `scripts/test-admission-kind.sh`, `scripts/test-cosign-admission-kind.sh` |
| mTLS, cert lifecycle, network baseline, BYOK, PITR drill, HPA failover | `scripts/test-mtls-baseline-kind.sh`, `test-cert-lifecycle-kind.sh`, `test-network-baseline-kind.sh`, `test-byok-kms-kind.sh`, `test-pitr-restore-drill-kind.sh`, `test-hpa-failover-kind.sh` |

The scripts that need a local registry (cosign, chart promotion) create one themselves; see the header of each script.

## 3. The Hold Desk product
Use release-hold-desk-deploy (render and install scripts per tier). LiteLLM needs two Secrets you create yourself and never commit:
`litellm-master-key` and `litellm-provider-key`. Backend skills test: `scripts/skills-kind-test.sh` in release-hold-desk-backend.

## Not testable locally
Anything marked `built not verified` in `capabilities/CAPABILITIES.md`: real cloud WAF and private link, live multi-zone failover,
published GHCR charts and keyless signing of charts, the client ERP sandbox.
