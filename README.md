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
