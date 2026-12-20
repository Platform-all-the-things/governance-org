#!/usr/bin/env python3
"""CODEOWNERS discipline-team split proposal linter (capability row 4.1 doable slice).

Validates that:
  1. All five discipline teams (frontend, backend, ai-engineering, platform-foundation,
     security) are declared and used across the split (no monolith, no personal handles).
  2. Every repository profile defined in config/profiles.yaml has a valid CODEOWNERS entry.
  3. Under GitHub CODEOWNERS last-match-wins semantics, sensitive paths
     (policy, tools.yaml, data-classification.yaml, workflows) require review from
     @Platform-all-the-things/security or @Platform-all-the-things/platform-foundation.

Usage:
  check_codeowners_split.py check-proposal <proposal.yaml> --profiles config/profiles.yaml [--doc docs/proposals/codeowners-split.md]
  check_codeowners_split.py check-file <CODEOWNERS>
"""
import argparse
import fnmatch
import os
import re
import sys

import yaml

DEFAULT_ORG = "Platform-all-the-things"
REQUIRED_DISCIPLINE_TEAMS = (
    "frontend",
    "backend",
    "ai-engineering",
    "platform-foundation",
    "security",
)
SENSITIVE_REVIEWER_TEAMS = ("security", "platform-foundation")

# Representative paths probed against CODEOWNERS using GitHub last-match-wins semantics.
SENSITIVE_PROBES = {
    "policy": ("policy/rego/images.rego", "policy/allowed-registries.json"),
    "tools.yaml": ("tools.yaml", "registry/tools.yaml"),
    "data-classification.yaml": ("data-classification.yaml", "registry/data-classification.yaml"),
    "workflows": (".github/workflows/ci.yml", ".github/workflows/promote-production.yml"),
}

TEAM_HANDLE_RE = re.compile(r"^@([A-Za-z0-9_.-]+)/([a-z0-9][a-z0-9-]*)$")


def parse_codeowners(text):
    """Parse CODEOWNERS lines into list of (line_no, pattern, owners)."""
    rules = []
    errors = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments only after whitespace + '#'
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        parts = line.split()
        if len(parts) < 2:
            errors.append(f"line {idx}: rule {raw!r} must specify a pattern and at least one owner")
            continue
        pattern, owners = parts[0], parts[1:]
        rules.append((idx, pattern, owners))
    return rules, errors


def _match_pattern(pattern, rel_path):
    """Approximate GitHub CODEOWNERS / gitignore path matching for relative paths."""
    path = rel_path.lstrip("/")
    if pattern == "*":
        return True

    anchored = pattern.startswith("/")
    dir_only = pattern.endswith("/")
    pat = pattern.lstrip("/")

    if dir_only:
        prefix = pat.rstrip("/")
        if anchored:
            return path == prefix or path.startswith(prefix + "/")
        # Unanchored directory: match at root or any subdirectory segment
        parts = path.split("/")
        prefix_parts = prefix.split("/")
        if len(prefix_parts) == 1:
            return prefix in parts[:-1]
        for i in range(len(parts) - len(prefix_parts)):
            if parts[i : i + len(prefix_parts)] == prefix_parts:
                return True
        return False

    if anchored:
        return fnmatch.fnmatchcase(path, pat)

    if "/" in pat:
        if pat.startswith("**/"):
            sub = pat[3:]
            return fnmatch.fnmatchcase(path, sub) or fnmatch.fnmatchcase(
                os.path.basename(path), sub
            ) or any(
                fnmatch.fnmatchcase("/".join(path.split("/")[i:]), sub)
                for i in range(len(path.split("/")))
            )
        return fnmatch.fnmatchcase(path, pat)

    # Bare filename / glob without slash matches basename anywhere in repo
    return fnmatch.fnmatchcase(os.path.basename(path), pat) or fnmatch.fnmatchcase(path, pat)


def resolve_owners(rules, rel_path):
    """Return effective owners list for rel_path using last-match-wins semantics."""
    matched = []
    for _, pattern, owners in rules:
        if _match_pattern(pattern, rel_path):
            matched = owners
    return matched


def check_codeowners_text(
    text,
    label="CODEOWNERS",
    org=DEFAULT_ORG,
    allowed_teams=REQUIRED_DISCIPLINE_TEAMS,
    sensitive_reviewers=SENSITIVE_REVIEWER_TEAMS,
):
    """Validate a single CODEOWNERS body. Returns (problems, teams_used)."""
    problems = []
    teams_used = set()

    if not text or not str(text).strip():
        return [f"{label}: CODEOWNERS content is empty"], teams_used

    rules, parse_errors = parse_codeowners(text)
    problems.extend(f"{label}: {e}" for e in parse_errors)
    if not rules:
        problems.append(f"{label}: no CODEOWNERS rules found")
        return problems, teams_used

    allowed_set = set(allowed_teams)
    has_catchall = False

    for line_no, pattern, owners in rules:
        if pattern == "*":
            has_catchall = True
        for owner in owners:
            m = TEAM_HANDLE_RE.match(owner)
            if not m:
                problems.append(
                    f"{label} line {line_no}: owner {owner!r} must be an org team handle (@{org}/<team>), not an individual user or invalid handle"
                )
                continue
            o_org, o_team = m.group(1), m.group(2)
            if o_org != org:
                problems.append(
                    f"{label} line {line_no}: owner {owner!r} uses wrong org {o_org!r} (expected {org!r})"
                )
            elif o_team not in allowed_set:
                problems.append(
                    f"{label} line {line_no}: team {o_team!r} is not an approved discipline team {sorted(allowed_set)}"
                )
            else:
                teams_used.add(o_team)

    if not has_catchall:
        problems.append(f"{label}: missing default catch-all '*' rule")

    required_handles = {f"@{org}/{t}" for t in sensitive_reviewers}
    for category, probe_paths in SENSITIVE_PROBES.items():
        for probe in probe_paths:
            effective = resolve_owners(rules, probe)
            if not effective:
                problems.append(
                    f"{label}: sensitive path {probe!r} ({category}) has no matching CODEOWNERS rule"
                )
            elif not (set(effective) & required_handles):
                problems.append(
                    f"{label}: sensitive path {probe!r} ({category}) resolves to {effective}, "
                    f"missing required security or platform review ({sorted(required_handles)})"
                )

    return problems, teams_used


def check_proposal_doc(doc_path):
    """Verify the markdown proposal document exists and covers all discipline teams and sensitive paths."""
    problems = []
    try:
        with open(doc_path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        return [f"proposal doc {doc_path}: cannot read ({exc})"]

    for team in REQUIRED_DISCIPLINE_TEAMS:
        if team not in text:
            problems.append(f"proposal doc {doc_path}: missing discipline team {team!r}")
    for key in ("policy", "tools.yaml", "data-classification.yaml", "workflows"):
        if key not in text:
            problems.append(f"proposal doc {doc_path}: missing sensitive path class {key!r}")
    return problems


def check_proposal(proposal_data, profiles_data, doc_path=None):
    """Validate proposal YAML data against profiles.yaml data. Returns list of problems."""
    problems = []
    if not isinstance(proposal_data, dict):
        return ["proposal must be a YAML mapping"]

    org = str(proposal_data.get("org") or DEFAULT_ORG)
    declared_teams = proposal_data.get("discipline_teams") or []
    if not isinstance(declared_teams, list):
        problems.append("discipline_teams must be a list")
        declared_teams = []

    missing_teams = sorted(set(REQUIRED_DISCIPLINE_TEAMS) - set(declared_teams))
    if missing_teams:
        problems.append(f"proposal missing required discipline team(s): {missing_teams}")

    sensitive_reviewers = proposal_data.get("sensitive_reviewers") or list(SENSITIVE_REVIEWER_TEAMS)
    if not (set(sensitive_reviewers) & set(SENSITIVE_REVIEWER_TEAMS)):
        problems.append("sensitive_reviewers must include security and/or platform-foundation")

    expected_profiles = set((profiles_data or {}).get("profiles", {}).keys())
    if not expected_profiles:
        problems.append("profiles.yaml defines no repository profiles")

    proposal_profiles = proposal_data.get("profiles") or {}
    if not isinstance(proposal_profiles, dict):
        problems.append("proposal.profiles must be a mapping")
        proposal_profiles = {}

    for prof in sorted(expected_profiles):
        if prof not in proposal_profiles:
            problems.append(f"repo profile {prof!r} is missing a CODEOWNERS entry in proposal")
            continue
        entry = proposal_profiles[prof]
        if not isinstance(entry, dict) or not entry.get("codeowners"):
            problems.append(f"repo profile {prof!r} has an empty or invalid CODEOWNERS entry")
            continue
        errs, _ = check_codeowners_text(
            entry["codeowners"],
            label=f"profile:{prof}",
            org=org,
            allowed_teams=declared_teams or REQUIRED_DISCIPLINE_TEAMS,
            sensitive_reviewers=sensitive_reviewers,
        )
        problems.extend(errs)

    # Check per-repository proposals and verify genuine multi-discipline team split
    repos = proposal_data.get("repositories") or {}
    if not isinstance(repos, dict) or not repos:
        problems.append("proposal.repositories must map repositories to discipline-team CODEOWNERS")
        repos = {}

    all_repo_teams = set()
    default_owner_teams = set()
    for rname, rentry in sorted(repos.items()):
        if not isinstance(rentry, dict):
            problems.append(f"repository {rname!r}: entry must be a mapping")
            continue
        rprof = rentry.get("profile")
        if expected_profiles and rprof not in expected_profiles:
            problems.append(
                f"repository {rname!r}: profile {rprof!r} is not in profiles.yaml ({sorted(expected_profiles)})"
            )
        co = rentry.get("codeowners")
        errs, used = check_codeowners_text(
            co,
            label=f"repo:{rname}",
            org=org,
            allowed_teams=declared_teams or REQUIRED_DISCIPLINE_TEAMS,
            sensitive_reviewers=sensitive_reviewers,
        )
        problems.extend(errs)
        all_repo_teams.update(used)
        if co:
            rules, _ = parse_codeowners(co)
            for own in resolve_owners(rules, "README.md"):
                m = TEAM_HANDLE_RE.match(own)
                if m:
                    default_owner_teams.add(m.group(2))

    unused_teams = sorted(set(REQUIRED_DISCIPLINE_TEAMS) - all_repo_teams)
    if unused_teams:
        problems.append(
            f"CODEOWNERS split does not assign all discipline teams across repositories; unused: {unused_teams}"
        )

    if len(default_owner_teams) < 3:
        problems.append(
            f"CODEOWNERS split is still monolithic across default repo ownership (only {sorted(default_owner_teams)}); "
            "expected split across discipline teams (frontend, backend, ai-engineering, platform-foundation)"
        )

    if doc_path:
        problems.extend(check_proposal_doc(doc_path))

    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prop = sub.add_parser("check-proposal", help="Lint CODEOWNERS split proposal YAML against profiles.yaml")
    p_prop.add_argument("proposal")
    p_prop.add_argument("--profiles", required=True)
    p_prop.add_argument("--doc", default=None)

    p_file = sub.add_parser("check-file", help="Lint a single CODEOWNERS file")
    p_file.add_argument("file")
    p_file.add_argument("--org", default=DEFAULT_ORG)

    args = parser.parse_args(argv)

    if args.cmd == "check-file":
        try:
            with open(args.file, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            print(f"codeowners-split-lint: FAIL cannot read {args.file}: {exc}")
            return 1
        problems, _ = check_codeowners_text(text, label=args.file, org=args.org)
    else:
        try:
            with open(args.proposal, encoding="utf-8") as fh:
                proposal_data = yaml.safe_load(fh)
            with open(args.profiles, encoding="utf-8") as fh:
                profiles_data = yaml.safe_load(fh)
        except (OSError, yaml.YAMLError) as exc:
            print(f"codeowners-split-lint: FAIL cannot read YAML: {exc}")
            return 1
        problems = check_proposal(proposal_data, profiles_data, doc_path=args.doc)

    for p in problems:
        print(f"codeowners-split-lint: FAIL {p}")
    print("codeowners-split-lint: FAIL" if problems else "codeowners-split-lint: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
