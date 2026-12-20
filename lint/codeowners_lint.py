#!/usr/bin/env python3
"""Lint a CODEOWNERS file against config/codeowners-policy.yaml.

Checks: syntax, owners are allowed teams (no individuals, no e-mail), no duplicate patterns, enough distinct
teams (the split), and every security-sensitive path resolves (last match wins) to its required owner.
Pattern support: "*", "/dir/", "dir/", "/file", "*.ext", "path/*" and "**" segments; enough for our files.
  codeowners_lint.py --codeowners .github/CODEOWNERS [--policy config/codeowners-policy.yaml]
"""
import argparse, fnmatch, os, re, sys
import yaml

OWNER_RE = re.compile(r"^@[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def parse(text):
    rules, errs = [], []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #")[0].strip() if not raw.lstrip().startswith("#") else ""
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            errs.append(f"line {n}: pattern {parts[0]!r} has no owner (an ownerless pattern removes ownership)")
            continue
        rules.append((n, parts[0], parts[1:]))
    return rules, errs


def matches(pattern, path):
    p = pattern
    if p == "*":
        return True
    anchored = p.startswith("/")
    p = p.lstrip("/")
    if p.endswith("/"):
        d = p.rstrip("/")
        if anchored:
            return path.startswith(d + "/")
        return path.startswith(d + "/") or ("/" + d + "/") in ("/" + path)
    if anchored or "/" in p:
        rx = re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        return re.fullmatch(rx, path) is not None or re.fullmatch(rx + "/.*", path) is not None
    return fnmatch.fnmatch(os.path.basename(path), p)


def owners_for(rules, path):
    hit = []
    for _, pat, owners in rules:
        if matches(pat, path):
            hit = owners
    return hit


def lint(codeowners_text, policy):
    rules, errs = parse(codeowners_text)
    allowed = set(policy["allowedOwners"])
    seen = {}
    for n, pat, owners in rules:
        if pat in seen:
            errs.append(f"line {n}: duplicate pattern {pat!r} (first at line {seen[pat]}); only the last one counts")
        seen.setdefault(pat, n)
        for o in owners:
            if not OWNER_RE.match(o):
                errs.append(f"line {n}: owner {o!r} is not a team (@org/team); individuals and e-mail are not allowed")
            elif o not in allowed:
                errs.append(f"line {n}: owner {o!r} is not in the allowed teams")
    teams = {o for _, _, owners in rules for o in owners if OWNER_RE.match(o)}
    if len(teams) < policy["minDistinctTeams"]:
        errs.append(f"only {len(teams)} distinct team(s) listed, policy needs {policy['minDistinctTeams']} (ownership is not split)")
    for r in policy["required"]:
        got = owners_for(rules, r["path"])
        if r["owner"] not in got:
            errs.append(f"{r['path']}: resolves to {got or 'no owner'}, must include {r['owner']}")
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--codeowners", required=True)
    ap.add_argument("--policy", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "codeowners-policy.yaml"))
    a = ap.parse_args(argv)
    errs = lint(open(a.codeowners).read(), yaml.safe_load(open(a.policy)))
    for e in errs:
        print("FAIL", e)
    print("codeowners-lint:", "FAIL" if errs else "ok")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
