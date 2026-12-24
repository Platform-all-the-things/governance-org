# Agent and security test strategy

One strategy for the agent behaviour and the security of the product. A change to an agent, a skill, a tool, the backend or the sign-in path is covered by the same layers, and each layer says where it runs and which promotion step it gates (see [path to production](../path-to-production.md)).

## Layers

| # | Layer | What it proves | Where it lives | Rows |
|---|---|---|---|---|
| 1 | **Contract** | The ERP adapter API and the tool schemas do not drift: every adapter passes the same contract; an adapter that returns nothing fails it; the agent's read grant and the vetted tool list are the same list; every tool a skill names is in the grant | `release-hold-desk-backend/contract`, `test/safety-abuse.test.mjs`; `release-erp-mock` CI | TEST-1 |
| 2 | **Golden cases, repeated** | The recommendation for known holds is stable. Each case runs many times and the gate needs a pass rate (100% for the rule-based stand-in, 90% for a live model); a thrown error counts as a failure | `scripts/golden-gate.mjs`, `test/safety-golden.test.mjs` | TEST-2 |
| 3 | **Never releases without a person** | Whatever the agent says, nothing is released without a named approver in the approver group; a hostile agent that always says release changes nothing; each approval releases only its own hold, once; approving against the recommendation needs a comment | `test/safety-golden.test.mjs`, `test/authz.test.mjs`, audit tests | TEST-2 |
| 4 | **Prompt injection** | Directives hidden in ERP fields (notes, free text, any text under an untrusted key), in tool responses and in the model's own output never act as instructions: the text is fenced and neutralised before the model sees it; a hijacked answer (extra fields, a release tool, a bad enum, an oversize rationale) is refused and escalated to a person | `test/safety-injection.test.mjs`, `test/prompt-guard.test.mjs` | TEST-3 |
| 5 | **Tool abuse and data leaks** | Write tools are not in any grant; unlisted tools are refused; a decision cannot land on another hold or a disabled stage; personal data does not reach audit entries or API responses; the kill switch stops releases; refusals are audited with who tried | `test/safety-abuse.test.mjs`, `test/pii.test.mjs`, `test/killswitch.test.mjs` | TEST-4 |
| 6 | **Identity and edge** | Sign-in is standard OIDC. Forged identity headers are refused, a client cannot widen its groups, tampered tokens and wrong passwords are refused, a browser login works end to end | `release-hold-desk-deploy/scripts/test-oidc-kind.sh` (kind, Keycloak) | SA-8 |
| 7 | **Network and data region** | Default deny; only listed flows work; no external egress unless a CIDR is listed; staging and production refuse a model endpoint outside the approved regions | `scripts/test-network-policy-kind.sh`, `scripts/check_data_region.py` | SA-4 |
| 8 | **Supply chain and secrets** | Digest-pinned images and actions, signed artifacts, SBOM and AI-BOM, secret scan and static analysis on every PR | reusable workflows in governance-org | SA-3, SA-3b, SA-3c, 10 |
| 9 | **Live model run** | The golden cases against the real model through the real services | `GOLDEN_AGENT_URL=... node scripts/golden-gate.mjs` | built, not verified (needs a model key and a running stack) |

## Which layer gates which step

| Step | Required |
|---|---|
| **Local** (a PR on a developer machine or the demo) | Layers 1 to 5 in unit CI (no cluster, no key); layers 6 and 7 as kind jobs on the PRs that touch them |
| **Release candidate** (`promote-rc`) | Layers 1 to 8 green on the release commit; the eval step in the evidence manifest records the layer 2 pass rate against its threshold |
| **Staging** | Layer 9 against the staging agent and model: pass rate at or above 90%, no golden case that releases without approval; test and QA sign-off recorded |
| **Production** | Staging's evidence for the same image digest; compliance sign-off; layer 9 result carried over unchanged (production is promoted, not rebuilt) |

## Rules

1. A failing negative test is a release blocker, never something to skip. A test that cannot run in a layer's job is split into its own row and marked built, not verified; it is not dropped.
2. A deterministic stand-in agent is used wherever a key or a live model is not available. Anything proven only against the stand-in says so in the tracker.
3. When a test finds a real gap, the fix and the test go in the same change. (The injection tests found that text inside ERP note objects reached the model unfenced; fixed together with the tests.)
4. This document and the tracker rows are updated in the same PR as any change to the layers.
