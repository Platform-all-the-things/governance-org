#!/usr/bin/env python3
"""Threat-model PR gate (capability row S3.3 / A3).

Inspects a pull request diff (git base..head or directory snapshot) and enforces that
any PR adding or modifying a write tool, adding a write ToolGrant, or introducing /
enabling a new stage includes:
  1. A completed STRIDE + OWASP LLM/Agentic threat-model checklist markdown file.
  2. A completed Security CODEOWNER review marker (@Platform-all-the-things/security).

Usage:
  threat_model_gate.py check-git --repo <dir> --base <ref> --head <ref>
      [--checklist-dir docs/threat-models]
      [--security-owner @Platform-all-the-things/security]
      [--pr-reviews-json <path>]
  threat_model_gate.py check-checklist <file>
      [--security-owner @Platform-all-the-things/security]
"""
import argparse
import json
import os
import re
import subprocess
import sys

import yaml

DEFAULT_SECURITY_OWNER = "@Platform-all-the-things/security"
DEFAULT_CHECKLIST_DIRS = (
    "docs/threat-models/",
    "threat-models/",
    "security/threat-models/",
)
TEMPLATE_EXCLUSIONS = {
    "templates/threat-model-checklist.md",
}

WRITE_VERBS = {"write", "create", "update", "patch", "delete", "mutate", "exec", "release"}

STRIDE_REQUIRED = (
    ("Spoofing", re.compile(r"spoofing", re.IGNORECASE)),
    ("Tampering", re.compile(r"tampering", re.IGNORECASE)),
    ("Repudiation", re.compile(r"repudiation", re.IGNORECASE)),
    ("Information Disclosure", re.compile(r"information\s+disclosure", re.IGNORECASE)),
    ("Denial of Service", re.compile(r"denial\s+of\s+service", re.IGNORECASE)),
    ("Elevation of Privilege", re.compile(r"elevation\s+of\s+privilege", re.IGNORECASE)),
)

OWASP_REQUIRED = (
    ("LLM01", re.compile(r"\bLLM01\b", re.IGNORECASE)),
    ("LLM02", re.compile(r"\bLLM02\b", re.IGNORECASE)),
    ("LLM06", re.compile(r"\bLLM06\b", re.IGNORECASE)),
    ("LLM07", re.compile(r"\bLLM07\b", re.IGNORECASE)),
    ("ASI01", re.compile(r"\bASI01\b", re.IGNORECASE)),
    ("ASI02", re.compile(r"\bASI02\b", re.IGNORECASE)),
)

PLACEHOLDER_PATTERNS = (
    re.compile(r"<[^>]+>"),
    re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b", re.IGNORECASE),
    re.compile(r"^\s*(?:n/?a|none|pending|\.+|-+)\s*$", re.IGNORECASE),
)

UNCHECKED_RE = re.compile(r"^\s*[-*]\s*\[\s\]\s+", re.MULTILINE)
CHECKED_LINE_RE = re.compile(r"^\s*[-*]\s*\[[xX]\]\s+(.+)$")
REVIEW_MARKER_RE = re.compile(
    r"^\s*(?:[-*]\s*)?Security-CODEOWNER-Review\s*:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)


def _normalize_rel(path):
    return path.replace("\\", "/").lstrip("./")


def _safe_load_yaml_docs(text):
    if not text or not text.strip():
        return []
    try:
        return [doc for doc in yaml.safe_load_all(text) if isinstance(doc, dict)]
    except yaml.YAMLError:
        return []


def _is_write_tool_entry(entry):
    if not isinstance(entry, dict):
        return False
    if entry.get("writes") is True or entry.get("write") is True:
        return True
    for key in ("mode", "access", "kind", "effect"):
        val = str(entry.get(key, "")).strip().lower()
        if val in ("write", "read-write", "readwrite", "rw", "mutate"):
            return True
    return False


def _parse_tools_map(text):
    out = {}
    for doc in _safe_load_yaml_docs(text):
        tools = doc.get("tools")
        if isinstance(tools, list):
            for entry in tools:
                if isinstance(entry, dict) and entry.get("name"):
                    out[str(entry["name"])] = entry
        elif isinstance(tools, dict):
            for name, entry in tools.items():
                if isinstance(entry, dict):
                    merged = dict(entry)
                    merged.setdefault("name", str(name))
                    out[str(name)] = merged
    return out


def _collect_write_tool_names(files_map):
    names = set()
    for path, content in files_map.items():
        if os.path.basename(path) == "tools.yaml":
            for name, entry in _parse_tools_map(content).items():
                if _is_write_tool_entry(entry):
                    names.add(name)
    return names


def _parse_stages_map(text):
    out = {}
    for doc in _safe_load_yaml_docs(text):
        stages = doc.get("stages")
        if isinstance(stages, list):
            for entry in stages:
                if isinstance(entry, dict) and entry.get("name"):
                    out[str(entry["name"])] = entry
        elif isinstance(stages, dict):
            for name, entry in stages.items():
                if isinstance(entry, dict):
                    merged = dict(entry)
                    merged.setdefault("name", str(name))
                    out[str(name)] = merged
    return out


def _toolgrant_is_write(doc, known_write_tools):
    if doc.get("kind") != "ToolGrant":
        return False
    spec = doc.get("spec") or {}
    if _is_write_tool_entry(spec):
        return True
    for key in ("verbs", "permissions", "actions", "capabilities"):
        vals = spec.get(key) or []
        if isinstance(vals, str):
            vals = [vals]
        for v in vals:
            if str(v).strip().lower() in WRITE_VERBS:
                return True
    tools = spec.get("tools") or []
    if isinstance(tools, list):
        for item in tools:
            if isinstance(item, str) and item in known_write_tools:
                return True
            if isinstance(item, dict):
                if _is_write_tool_entry(item):
                    return True
                if str(item.get("name", "")) in known_write_tools:
                    return True
    return False


def _toolgrant_name(doc, idx):
    meta = doc.get("metadata") or {}
    return str(meta.get("name") or f"doc-{idx}")


def detect_triggers(base_files, head_files, changed_paths):
    """Return sorted list of trigger descriptions requiring a threat-model checklist."""
    norm_base = {_normalize_rel(k): v for k, v in base_files.items()}
    norm_head = {_normalize_rel(k): v for k, v in head_files.items()}
    changed = sorted({_normalize_rel(p) for p in changed_paths})

    known_write_tools = _collect_write_tool_names(norm_base) | _collect_write_tool_names(norm_head)
    triggers = []

    for path in changed:
        base_text = norm_base.get(path, "")
        head_text = norm_head.get(path, "")
        base_name = os.path.basename(path)

        # 1. Write tools in tools.yaml
        if base_name == "tools.yaml":
            base_tools = _parse_tools_map(base_text)
            head_tools = _parse_tools_map(head_text)
            for tname, hentry in sorted(head_tools.items()):
                bentry = base_tools.get(tname)
                head_is_write = _is_write_tool_entry(hentry)
                base_is_write = _is_write_tool_entry(bentry) if bentry is not None else False
                if bentry is None and head_is_write:
                    triggers.append(f"write-tool added in {path}: {tname}")
                elif bentry is not None and hentry != bentry and (head_is_write or base_is_write):
                    triggers.append(f"write-tool modified in {path}: {tname}")

        # 2. New or newly enabled stages in stages.yaml
        if base_name == "stages.yaml":
            base_stages = _parse_stages_map(base_text)
            head_stages = _parse_stages_map(head_text)
            for sname, hentry in sorted(head_stages.items()):
                bentry = base_stages.get(sname)
                if bentry is None:
                    triggers.append(f"new-stage added in {path}: {sname}")
                elif not bool(bentry.get("enabled")) and bool(hentry.get("enabled")):
                    triggers.append(f"new-stage enabled in {path}: {sname}")

        # 3. YAML manifests: ToolGrant resources and Skill tool grants / new stage skills
        if path.endswith((".yaml", ".yml")):
            base_docs = _safe_load_yaml_docs(base_text)
            head_docs = _safe_load_yaml_docs(head_text)

            base_grants = {
                _toolgrant_name(d, i): d
                for i, d in enumerate(base_docs)
                if d.get("kind") == "ToolGrant"
            }
            for i, hdoc in enumerate(head_docs):
                if hdoc.get("kind") == "ToolGrant":
                    gname = _toolgrant_name(hdoc, i)
                    bdoc = base_grants.get(gname)
                    if _toolgrant_is_write(hdoc, known_write_tools) and hdoc != bdoc:
                        triggers.append(f"write-tool-grant in {path}: {gname}")

            # Skill manifests (ToolGrant via spec.tools + new stage skill)
            if base_name == "skill.yaml":
                if not base_text.strip() and head_text.strip():
                    stage = None
                    for d in head_docs:
                        if isinstance(d.get("spec"), dict) and d["spec"].get("stage"):
                            stage = str(d["spec"]["stage"])
                    triggers.append(f"new-stage skill added in {path}: {stage or os.path.dirname(path)}")
                base_skill_tools = set()
                for d in base_docs:
                    for t in (d.get("spec") or {}).get("tools") or []:
                        if isinstance(t, str):
                            base_skill_tools.add(t)
                for d in head_docs:
                    for t in (d.get("spec") or {}).get("tools") or []:
                        if isinstance(t, str) and t in known_write_tools and t not in base_skill_tools:
                            triggers.append(f"write-tool-grant added to skill in {path}: {t}")

    return sorted(set(triggers))


def _is_checklist_path(path, checklist_dirs):
    norm = _normalize_rel(path)
    if norm in TEMPLATE_EXCLUSIONS or not norm.endswith(".md"):
        return False
    for prefix in checklist_dirs:
        p = _normalize_rel(prefix)
        if not p.endswith("/"):
            p += "/"
        if norm.startswith(p):
            return True
    return False


def _has_substantive_rationale(line_body):
    # Extract text after ':' or '--' or '—'
    parts = re.split(r":|—|--", line_body, maxsplit=1)
    if len(parts) < 2:
        return False
    rationale = parts[1].strip().strip("`").strip()
    if len(rationale) < 10:
        return False
    for rx in PLACEHOLDER_PATTERNS:
        if rx.search(rationale):
            return False
    return True


def validate_checklist(text, security_owner=DEFAULT_SECURITY_OWNER):
    """Validate a threat-model checklist markdown document. Return list of problems."""
    problems = []
    if not text or not text.strip():
        return ["checklist file is empty"]

    unchecked = UNCHECKED_RE.findall(text)
    if unchecked:
        problems.append(f"checklist has {len(unchecked)} unchecked item(s) ('- [ ]')")

    checked_lines = []
    for raw_line in text.splitlines():
        m = CHECKED_LINE_RE.match(raw_line)
        if m:
            checked_lines.append(m.group(1).strip())

    # Validate STRIDE coverage
    for label, rx in STRIDE_REQUIRED:
        matches = [line for line in checked_lines if rx.search(line)]
        if not matches:
            problems.append(f"missing completed STRIDE item: {label}")
        elif not any(_has_substantive_rationale(line) for line in matches):
            problems.append(f"STRIDE item {label!r} lacks a concrete non-placeholder mitigation")

    # Validate OWASP LLM / Agentic coverage
    for code, rx in OWASP_REQUIRED:
        matches = [line for line in checked_lines if rx.search(line)]
        if not matches:
            problems.append(f"missing completed OWASP LLM/Agentic item: {code}")
        elif not any(_has_substantive_rationale(line) for line in matches):
            problems.append(f"OWASP item {code!r} lacks a concrete non-placeholder mitigation")

    # Validate Security CODEOWNER review marker (metadata line + checked sign-off box)
    marker_match = REVIEW_MARKER_RE.search(text)
    if not marker_match:
        problems.append(
            f"missing Security-CODEOWNER-Review metadata marker (expected {security_owner} with status: approved)"
        )
    else:
        marker_val = marker_match.group(1)
        if security_owner.lower() not in marker_val.lower():
            problems.append(
                f"Security-CODEOWNER-Review marker must reference {security_owner}, got {marker_val!r}"
            )
        if not re.search(r"\bstatus\s*:\s*approved\b", marker_val, re.IGNORECASE):
            problems.append(
                f"Security-CODEOWNER-Review marker must declare 'status: approved', got {marker_val!r}"
            )
        if re.search(r"\b(?:pending|tbd|todo|requested)\b", marker_val, re.IGNORECASE):
            problems.append(
                f"Security-CODEOWNER-Review marker is still pending/incomplete: {marker_val!r}"
            )

    signoff_lines = [
        line
        for line in checked_lines
        if re.search(r"security\s+codeowner\s+review", line, re.IGNORECASE)
        and security_owner.lower() in line.lower()
    ]
    if not signoff_lines:
        problems.append(
            f"missing checked 'Security CODEOWNER review ({security_owner})' sign-off item"
        )
    elif not any(_has_substantive_rationale(line) for line in signoff_lines):
        problems.append("Security CODEOWNER review sign-off lacks a concrete approval note")

    return problems


def validate_pr_reviews(reviews_json_path, required_reviewers=None):
    """Optionally verify GitHub PR reviews JSON contains at least one APPROVED review."""
    try:
        with open(reviews_json_path, encoding="utf-8") as fh:
            reviews = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot read PR reviews JSON {reviews_json_path}: {exc}"]
    if not isinstance(reviews, list):
        return ["PR reviews JSON must be a list"]

    approved_users = {
        str((r.get("user") or {}).get("login", "")).lower()
        for r in reviews
        if isinstance(r, dict) and str(r.get("state", "")).upper() == "APPROVED"
    }
    if not approved_users:
        return ["PR reviews JSON contains no APPROVED review"]
    if required_reviewers:
        allowed = {u.lower().lstrip("@") for u in required_reviewers}
        if not (approved_users & allowed):
            return [
                f"no APPROVED review from required security reviewers ({sorted(allowed)}); found {sorted(approved_users)}"
            ]
    return []


def evaluate_pr(
    base_files,
    head_files,
    changed_paths,
    checklist_dirs=DEFAULT_CHECKLIST_DIRS,
    security_owner=DEFAULT_SECURITY_OWNER,
    pr_reviews_json=None,
    required_reviewers=None,
):
    """Run full threat-model gate evaluation. Returns (triggers, checklist_paths, problems)."""
    triggers = detect_triggers(base_files, head_files, changed_paths)
    if not triggers:
        return [], [], []

    norm_head = {_normalize_rel(k): v for k, v in head_files.items()}
    checklist_paths = sorted(
        _normalize_rel(p)
        for p in changed_paths
        if _is_checklist_path(p, checklist_dirs) and _normalize_rel(p) in norm_head
    )

    problems = []
    if not checklist_paths:
        problems.append(
            "PR requires a completed threat-model checklist under one of "
            f"{list(checklist_dirs)} because it triggered: {', '.join(triggers)}"
        )
        return triggers, [], problems

    valid_found = False
    per_file_errors = []
    for cpath in checklist_paths:
        errs = validate_checklist(norm_head[cpath], security_owner=security_owner)
        if not errs:
            valid_found = True
        else:
            per_file_errors.extend([f"{cpath}: {e}" for e in errs])

    if not valid_found:
        problems.extend(per_file_errors)

    if pr_reviews_json:
        problems.extend(validate_pr_reviews(pr_reviews_json, required_reviewers=required_reviewers))

    return triggers, checklist_paths, problems


def _git(repo, *args):
    proc = subprocess.run(
        ["git", "-C", repo, *args],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _git_show_optional(repo, ref, path):
    proc = subprocess.run(
        ["git", "-C", repo, "show", f"{ref}:{path}"],
        check=False,
        capture_output=True,
        text=True,
    )
    return proc.stdout if proc.returncode == 0 else ""


def _git_list_files(repo, ref):
    out = _git(repo, "ls-tree", "-r", "--name-only", ref)
    return [line.strip() for line in out.splitlines() if line.strip()]


def load_git_diff_context(repo, base_ref, head_ref):
    diff_out = _git(repo, "diff", "--name-only", f"{base_ref}..{head_ref}")
    changed = [line.strip() for line in diff_out.splitlines() if line.strip()]

    # Always include tools.yaml from base and head so write-tool grant checks know write tools
    base_tree = _git_list_files(repo, base_ref)
    head_tree = _git_list_files(repo, head_ref)
    interesting = set(changed) | {
        p for p in (base_tree + head_tree) if os.path.basename(p) == "tools.yaml"
    }

    base_files = {}
    head_files = {}
    for p in sorted(interesting):
        b = _git_show_optional(repo, base_ref, p)
        if b:
            base_files[p] = b
        h = _git_show_optional(repo, head_ref, p)
        if h:
            head_files[p] = h
    return base_files, head_files, changed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_git = sub.add_parser("check-git", help="Check a git base..head diff")
    p_git.add_argument("--repo", default=".")
    p_git.add_argument("--base", required=True)
    p_git.add_argument("--head", default="HEAD")
    p_git.add_argument("--checklist-dir", action="append", default=[])
    p_git.add_argument("--security-owner", default=DEFAULT_SECURITY_OWNER)
    p_git.add_argument("--pr-reviews-json", default=None)
    p_git.add_argument("--required-reviewer", action="append", default=[])

    p_chk = sub.add_parser("check-checklist", help="Validate a single checklist file")
    p_chk.add_argument("file")
    p_chk.add_argument("--security-owner", default=DEFAULT_SECURITY_OWNER)

    args = parser.parse_args(argv)

    if args.cmd == "check-checklist":
        try:
            with open(args.file, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            print(f"threat-model-gate: cannot read {args.file}: {exc}")
            return 1
        problems = validate_checklist(text, security_owner=args.security_owner)
        for p in problems:
            print(f"threat-model-gate: FAIL {p}")
        print("threat-model-gate: FAIL" if problems else "threat-model-gate: ok")
        return 1 if problems else 0

    dirs = tuple(args.checklist_dir) if args.checklist_dir else DEFAULT_CHECKLIST_DIRS
    try:
        base_files, head_files, changed = load_git_diff_context(args.repo, args.base, args.head)
    except RuntimeError as exc:
        print(f"threat-model-gate: FAIL {exc}")
        return 1

    triggers, checklists, problems = evaluate_pr(
        base_files,
        head_files,
        changed,
        checklist_dirs=dirs,
        security_owner=args.security_owner,
        pr_reviews_json=args.pr_reviews_json,
        required_reviewers=args.required_reviewer or None,
    )
    if not triggers:
        print("threat-model-gate: ok (no write tool, write ToolGrant, or new stage changes detected)")
        return 0

    print(f"threat-model-gate: triggered by {len(triggers)} change(s):")
    for t in triggers:
        print(f"  - {t}")
    for c in checklists:
        print(f"threat-model-gate: inspected checklist {c}")
    for p in problems:
        print(f"threat-model-gate: FAIL {p}")
    print("threat-model-gate: FAIL" if problems else "threat-model-gate: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
