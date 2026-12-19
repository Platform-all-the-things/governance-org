#!/usr/bin/env python3
"""Fail if a blocked term appears in a tracked file name or file contents.

Blocked terms are stored only as SHA-256 hashes (config/forbidden-terms.sha256), so the list itself
does not reveal them. Terms of 5+ characters match as substrings; shorter terms match whole words.
Usage: forbidden_terms.py [root]   (default: current directory)
"""
import hashlib
import os
import re
import sys

HASH_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "forbidden-terms.sha256")
SKIP_DIRS = {".git", "__pycache__", ".venv"}
# Each line: "<sha256 hex>  <length>"
SUBSTRING_MIN = 5


def load_hashes(path=HASH_FILE):
    entries = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            digest, length = line.split()
            entries[digest] = int(length)
    return entries


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def find_matches(text, entries):
    text = text.lower()
    hits = set()
    words = set(re.split(r"[^a-z0-9]+", text))
    for w in words:
        if w and sha(w) in entries:
            hits.add("word")
    lengths = {n for n in entries.values() if n >= SUBSTRING_MIN}
    for n in lengths:
        for i in range(len(text) - n + 1):
            if sha(text[i:i + n]) in entries:
                hits.add("substring")
                break
    return hits


def scan(root, entries):
    problems = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if find_matches(rel, entries):
                problems.append((rel, "file name"))
            try:
                with open(path, encoding="utf-8") as fh:
                    content = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            if find_matches(content, entries):
                problems.append((rel, "contents"))
    return problems


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    problems = scan(root, load_hashes())
    for rel, where in problems:
        print(f"forbidden term in {where}: {rel}")
    if problems:
        print("forbidden-terms: FAIL")
        return 1
    print("forbidden-terms: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
