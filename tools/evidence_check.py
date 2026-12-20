#!/usr/bin/env python3
"""Check a release candidate evidence manifest for one promotion stage.

Usage:
  evidence_check.py check <manifest.json> --stage rc|staging|production
                    [--profile release] [--signoff-mode at-release|at-every-merge]
                    [--config profiles.yaml] [--digest sha256:...]
  evidence_check.py stamp <manifest.json> key.path=value [key.path=value ...]

check fails (exit 1) on any missing or malformed required field.
Required fields per stage come from config/profiles.yaml (evidence_required and
signoffs). With signoff_mode at-every-merge, the test and QA signoffs are
required from the rc stage on, because they were given at merge; with
at-release they are required at staging. Compliance is required at production.
Needs PyYAML.
"""
import argparse
import json
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import profile_gates  # noqa: E402

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def get(doc, path):
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def blank(v):
    return v is None or v == "" or v == [] or v == {}


def _file_ref(v):
    p = []
    if not isinstance(v, dict) or blank(v.get("path")):
        p.append("path missing")
    if not isinstance(v, dict) or not HEX64.match(str(v.get("sha256", ""))):
        p.append("sha256 must be 64 hex characters")
    return p


def _signoff(v):
    ok = isinstance(v, dict) and not blank(v.get("by")) and not blank(v.get("at"))
    return [] if ok else ["needs by and at"]


def _digest_in(key):
    def f(v):
        d = v.get(key) if isinstance(v, dict) else None
        return [] if isinstance(d, str) and DIGEST.match(d) else [f"{key} must be sha256:<64 hex>"]
    return f


def _provenance(v):
    p = []
    if not isinstance(v, dict) or blank(v.get("attestation_id")):
        p.append("attestation_id missing")
    return p + _digest_in("subject_digest")(v)


def _ai_prov(v):
    if not isinstance(v, dict) or v.get("declared") is not True:
        return ["declared must be true"]
    return [f"{k} missing" for k in ("model", "scope", "review") if blank(v.get(k))]


def _evals(v):
    if not isinstance(v, dict):
        return ["missing"]
    p = [f"{k} missing" for k in ("suite", "pass_rate", "threshold") if blank(v.get(k))]
    if p:
        return p
    if v.get("passed") is not True:
        p.append("passed must be true")
    if not (isinstance(v["pass_rate"], (int, float)) and isinstance(v["threshold"], (int, float))):
        p.append("pass_rate and threshold must be numbers")
    elif v["pass_rate"] < v["threshold"]:
        p.append("pass_rate is below threshold")
    return p


def _staging(v):
    p = []
    if not isinstance(v, dict) or v.get("passed") is not True:
        p.append("passed must be true")
    if blank(v.get("run_id") if isinstance(v, dict) else None):
        p.append("run_id missing")
    return p + _digest_in("digest")(v)


FORMAT = {
    "schema_version": lambda v: [] if v == 1 else ["must be 1"],
    "commit": lambda v: [] if re.match(r"^[0-9a-f]{40}$", str(v)) else ["must be a 40 character commit id"],
    "image_digest": lambda v: [] if DIGEST.match(str(v)) else ["must be sha256:<64 hex>"],
    "rc_tag": lambda v: [] if re.match(r"^rc-\d+\.\d+\.\d+-\d+$", str(v)) else ["must look like rc-<version>-<n>"],
    "version": lambda v: [] if re.match(r"^\d+\.\d+\.\d+$", str(v)) else ["must be major.minor.patch"],
    "sbom": _file_ref, "ai_bom": _file_ref,
    "provenance": _provenance, "ai_provenance": _ai_prov,
    "eval_results": _evals, "staging": _staging,
}


def required_fields(profile, stage, signoff_mode):
    promo = profile["promotion"]
    fields = list(promo[stage]["evidence_required"])
    needed = []
    if stage == "rc" and signoff_mode == "at-every-merge":
        needed += promo["staging"]["signoffs"]
    if stage == "staging" and signoff_mode == "at-release":
        needed += promo["staging"]["signoffs"]
    if stage == "production":
        # test and QA must be on record whichever mode gave them.
        needed += promo["staging"]["signoffs"] + promo["production"]["signoffs"]
    seen = set()
    return fields + [f"signoffs.{s}" for s in needed if not (s in seen or seen.add(s))]


def check(manifest, profile, stage, signoff_mode, digest=None):
    """Return a list of problems (empty means the manifest is complete for the stage)."""
    errs = []
    for path in required_fields(profile, stage, signoff_mode):
        v = get(manifest, path)
        if blank(v):
            errs.append(f"{path}: missing")
            continue
        fmt = FORMAT.get(path)
        if path.startswith("signoffs."):
            fmt = _signoff
        if fmt:
            errs += [f"{path}: {m}" for m in fmt(v)]
    if errs:
        return errs
    if get(manifest, "provenance.subject_digest") != manifest["image_digest"]:
        errs.append("provenance.subject_digest does not match image_digest")
    if digest and manifest["image_digest"] != digest:
        errs.append(f"image_digest {manifest['image_digest']} does not match expected {digest}")
    if stage == "production":
        if profile["promotion"]["production"].get("requires_same_digest_passed_staging"):
            if get(manifest, "staging.digest") != manifest["image_digest"]:
                errs.append("staging.digest does not match image_digest: this digest has not passed staging")
    return errs


def stamp(manifest, pairs):
    for pair in pairs:
        key, _, raw = pair.partition("=")
        if not key or not _:
            raise ValueError(f"expected key.path=value, got {pair!r}")
        # Only JSON booleans, null, quoted strings, objects and short integers are parsed;
        # anything else (a commit id, a version) stays a plain string.
        if raw in ("true", "false", "null") or raw.startswith('"') or raw.startswith("{") or re.fullmatch(r"-?\d{1,6}", raw):
            val = json.loads(raw)
        else:
            val = raw
        cur = manifest
        parts = key.split(".")
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
            if not isinstance(cur, dict):
                raise ValueError(f"{key}: {part} is not an object")
        cur[parts[-1]] = val
    return manifest


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("manifest")
    c.add_argument("--stage", required=True, choices=profile_gates.STAGES)
    c.add_argument("--profile", default="release")
    c.add_argument("--signoff-mode", choices=["at-release", "at-every-merge"])
    c.add_argument("--config", default=profile_gates.DEFAULT_CONFIG)
    c.add_argument("--digest")
    s = sub.add_parser("stamp")
    s.add_argument("manifest")
    s.add_argument("pairs", nargs="+")
    args = ap.parse_args(argv[1:])
    with open(args.manifest, encoding="utf-8") as f:
        manifest = json.load(f)
    if args.cmd == "stamp":
        try:
            stamp(manifest, args.pairs)
        except ValueError as e:
            print(f"stamp: {e}", file=sys.stderr)
            return 1
        with open(args.manifest, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")
        return 0
    cfg = profile_gates.load(args.config)
    profile = cfg["profiles"].get(args.profile)
    if not profile or profile.get("release_mode") != "rc-promotion":
        print(f"evidence: profile {args.profile!r} has no rc promotion path", file=sys.stderr)
        return 1
    mode = args.signoff_mode or profile["signoff_mode"]
    errs = check(manifest, profile, args.stage, mode, args.digest)
    for e in errs:
        print(f"evidence[{args.stage}]: {e}")
    if errs:
        return 1
    print(f"evidence[{args.stage}] OK ({mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
