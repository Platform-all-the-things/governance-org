# Tech debt and deferred decisions

Common register for known debt. One row per item: what, why deferred, trigger to do it, owner, linked capability row.
Add new items at the end with the next TD number. Status: todo, doing, done.

| id | item | why deferred | do it when | row | status |
|---|---|---|---|---|---|
| TD-1 | Split the agent layer (`releases/agent-layer`, agent test scripts and workflows, `tests/agent-grant`, `tests/gateway-quota`, `tests/spiffe`) out of foundation-cluster into `foundation-agent-layer` | Best practice (separate change rate, owner and release cadence), but no capability depends on it and all rows are green in one repo. Costs rewiring of BOM pins, compliance checker, cert tests and tracker evidence links, plus a new org repo that needs KB's approval | A second team owns the agent layer, or it needs its own release cadence, or a client wants the core without it | 48 | todo |
| TD-2 | Split the showcase (`charts/smoke-check`, `charts/backstage`, `spikes/`, demos) out into `foundation-showcase` | Same as TD-1; demo material does not gate the core | Showcase gets its own owner, or its CI noise slows core CI | 49 | todo |
| TD-3 | Pin `CORE_REF` in client-NAME-config's workflow to a released foundation-cluster version instead of `main` | foundation-cluster has no release tags yet (publishing needs KB's card) | First foundation-cluster release | 47 | todo |
| TD-4 | Chart signing: published GHCR charts carry build provenance only, no cosign signature; packages are private | Public visibility and tag cuts are KB's decision | KB makes packages public or approves a signing flow | 10g | todo |
| TD-5 | Gateway-level circuit breaking: agentgateway 1.8.1 has no breaker policy, so breakers live in the backend only (row 55) | Upstream feature missing | agentgateway ships a breaker or outlier policy | 55b | todo |
| TD-6 | Collector short component aliases are deprecated upstream (foundation-observability) | Works today | Next collector bump | - | todo |
| TD-7 | Production audit trail is in memory (two replicas cannot share the file store); needs the Postgres audit store | Needs a database driver in a zero-dependency service | KB approves adding a driver (or an audit sidecar) | SA-2b | done |
| TD-8 | governance-org has no real `.github/CODEOWNERS`: a test deliberately forbids adding one here (the real file is applied locally by KB with the org rulesets) | Policy of this repo: proposal-only | KB applies it with the rulesets | SA-3 | done |
| TD-9 | Semgrep is off in foundation-cluster, deploy, frontend, registry, observability: 24 findings to triage (Terraform false positives, dynamic urllib in scripts, curl-pipe in demo-kind.yml, IFS in the frontend entrypoint) | Findings need a per-repo decision (fix, or inline nosemgrep with reason) | Next security pass | SA-3c | done |
| TD-10 | Cloud-session commits are unsigned; only the Mac signs (key registered on c2pig, private half on KB's Mac), so "require signed commits" cannot be switched on org-wide | KB chose Mac-only signing; a cloud signing key means a private key in an environment variable readable by every command in the session | KB decides to put the key in the cloud environment, or moves agent pushes to a signing host | SA-7 | todo |
