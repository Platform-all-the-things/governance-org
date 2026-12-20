#!/usr/bin/env python3
"""Validate config/profiles.yaml and resolve a repository name to its profile.

Usage:
  profile_gates.py validate [profiles.yaml]
  profile_gates.py resolve <repo-name> [--config profiles.yaml]   # prints the profile as JSON
Needs PyYAML.
"""
import argparse
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lint"))
import check_repo_name  # noqa: E402

DEFAULT_CONFIG = os.path.join(HERE, "..", "config", "profiles.yaml")
STAGES = ("rc", "staging", "production")
EVIDENCE_FIELDS = {
    "schema_version", "repo", "profile", "version", "rc_tag", "commit", "image_digest",
    "sbom", "ai_bom", "provenance", "ai_provenance", "eval_results", "signoffs", "staging",
}
SIGNOFFS = {"test", "qa", "compliance"}
RELEASE_MODES = {"rc-promotion", "tag", "none"}


def load(path=DEFAULT_CONFIG):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def validate(cfg):
    """Return a list of problems (empty means valid)."""
    errs = []
    if not isinstance(cfg, dict):
        return ["top level must be a mapping"]
    if cfg.get("schema_version") != 1:
        errs.append("schema_version must be 1")
    modes = cfg.get("signoff_modes")
    if modes != ["at-release", "at-every-merge"]:
        errs.append("signoff_modes must be [at-release, at-every-merge]")
    profiles = cfg.get("profiles")
    if not isinstance(profiles, dict):
        return errs + ["profiles must be a mapping"]
    if set(profiles) != set(check_repo_name.PROFILES):
        errs.append(f"profiles must be exactly {sorted(check_repo_name.PROFILES)}, got {sorted(profiles)}")
    for name, p in profiles.items():
        where = f"profiles.{name}"
        if not isinstance(p, dict):
            errs.append(f"{where}: must be a mapping")
            continue
        merge = p.get("merge")
        if not isinstance(merge, dict) or not isinstance(merge.get("approvals"), int) \
                or isinstance(merge.get("approvals"), bool) or not 0 <= merge["approvals"] <= 6:
            errs.append(f"{where}.merge.approvals must be an integer 0..6")
        for k in ("code_owners", "dismiss_stale_approvals"):
            if not isinstance(merge, dict) or not isinstance(merge.get(k), bool):
                errs.append(f"{where}.merge.{k} must be a boolean")
        checks = p.get("required_checks")
        if not isinstance(checks, list) or not checks or not all(isinstance(c, str) for c in checks):
            errs.append(f"{where}.required_checks must be a non-empty list of strings")
        elif "baseline-scan" not in checks:
            errs.append(f"{where}.required_checks must include baseline-scan (every profile)")
        if p.get("release_mode") not in RELEASE_MODES:
            errs.append(f"{where}.release_mode must be one of {sorted(RELEASE_MODES)}")
        promo = p.get("promotion")
        if not isinstance(promo, dict):
            errs.append(f"{where}.promotion must be a mapping")
            continue
        if p.get("release_mode") != "rc-promotion":
            if promo:
                errs.append(f"{where}.promotion must be empty unless release_mode is rc-promotion")
            if "signoff_mode" in p:
                errs.append(f"{where}.signoff_mode only applies to rc-promotion profiles")
            continue
        if p.get("signoff_mode") not in (modes or []):
            errs.append(f"{where}.signoff_mode must be one of {modes}")
        if set(promo) != set(STAGES):
            errs.append(f"{where}.promotion must define exactly {list(STAGES)}")
            continue
        errs += _validate_promotion(where, p, promo)
    return errs


def _validate_promotion(where, p, promo):
    errs = []
    rc = promo["rc"]
    try:
        pat = re.compile(rc["tag_pattern"])
        if not {"version", "n"} <= set(pat.groupindex):
            errs.append(f"{where}.promotion.rc.tag_pattern needs named groups version and n")
    except (KeyError, re.error) as e:
        errs.append(f"{where}.promotion.rc.tag_pattern invalid: {e}")
    if "{version}" not in str(rc.get("branch_template", "")):
        errs.append(f"{where}.promotion.rc.branch_template must contain {{version}}")
    missing = set(rc.get("checks", [])) ^ set(p["required_checks"]) if isinstance(rc.get("checks"), list) else None
    if missing is None or missing:
        errs.append(f"{where}.promotion.rc.checks must equal required_checks")
    for stage in STAGES:
        s = promo[stage]
        ev = s.get("evidence_required")
        if not isinstance(ev, list) or not ev:
            errs.append(f"{where}.promotion.{stage}.evidence_required must be a non-empty list")
        else:
            unknown = set(ev) - EVIDENCE_FIELDS
            if unknown:
                errs.append(f"{where}.promotion.{stage}.evidence_required has unknown fields {sorted(unknown)}")
    for stage, env, team in (("staging", "staging", "quality-assurance"), ("production", "production", "compliance")):
        s = promo[stage]
        if s.get("environment") != env:
            errs.append(f"{where}.promotion.{stage}.environment must be {env}")
        if s.get("reviewer_team") != team:
            errs.append(f"{where}.promotion.{stage}.reviewer_team must be {team}")
        so = s.get("signoffs")
        if not isinstance(so, list) or not so or not set(so) <= SIGNOFFS:
            errs.append(f"{where}.promotion.{stage}.signoffs must be a non-empty subset of {sorted(SIGNOFFS)}")
    if promo["staging"].get("signoffs") != ["test", "qa"]:
        errs.append(f"{where}.promotion.staging.signoffs must be [test, qa]")
    if promo["production"].get("signoffs") != ["compliance"]:
        errs.append(f"{where}.promotion.production.signoffs must be [compliance]")
    if promo["production"].get("requires_same_digest_passed_staging") is not True:
        errs.append(f"{where}.promotion.production.requires_same_digest_passed_staging must be true")
    if "staging" not in promo["production"].get("evidence_required", []):
        errs.append(f"{where}.promotion.production.evidence_required must include staging")
    return errs


def resolve(name, cfg):
    """Return (profile_name, profile_dict). Raises ValueError for a bad name."""
    problems = check_repo_name.check(name)
    if problems:
        raise ValueError(f"{name}: " + "; ".join(problems))
    prefix = check_repo_name.profile_of(name)
    return prefix, cfg["profiles"][prefix]


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("path", nargs="?", default=DEFAULT_CONFIG)
    r = sub.add_parser("resolve")
    r.add_argument("name")
    r.add_argument("--config", default=DEFAULT_CONFIG)
    args = ap.parse_args(argv[1:])
    if args.cmd == "validate":
        errs = validate(load(args.path))
        for e in errs:
            print(f"profiles: {e}")
        if errs:
            return 1
        print("profiles.yaml OK")
        return 0
    try:
        name, prof = resolve(args.name, load(args.config))
    except ValueError as e:
        print(f"resolve: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"name": name, **prof}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
