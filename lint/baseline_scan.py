#!/usr/bin/env python3
"""Baseline scan: secret-shaped strings and the demo canary pattern.

The canary is a custom pattern, never a real token format. Usage: baseline_scan.py [root]
"""
import os
import re
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv"}
PATTERNS = {
    "demo canary": re.compile(r"DEMO-CANARY-[A-Z0-9]{16}"),
    "private key block": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "cloud access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    "google api key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "llm api key": re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    "jwt token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "database credential url": re.compile(r"\bpostgres(?:ql)?://[^/\s:@${<%]+:[^/\s@${<%]+@"),
    "generic secret assignment": re.compile(
        r"(?i)\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*['\"][^'\"\s]{16,}['\"]"
    ),
}


def scan_text(text):
    return [name for name, rx in PATTERNS.items() if rx.search(text)]


def scan(root):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            path = os.path.join(dirpath, fname)
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            for name in scan_text(text):
                findings.append((os.path.relpath(path, root), name))
    return findings


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    findings = scan(root)
    for rel, name in findings:
        print(f"baseline-scan: {name} in {rel}")
    print("baseline-scan: FAIL" if findings else "baseline-scan: ok")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
