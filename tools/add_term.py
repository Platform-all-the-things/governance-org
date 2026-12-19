#!/usr/bin/env python3
"""Append a blocked term to config/forbidden-terms.sha256 as a hash. Reads the term from stdin
so it never lands in shell history arguments. Usage: echo term | python3 tools/add_term.py"""
import hashlib
import os
import sys

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "forbidden-terms.sha256")
term = sys.stdin.readline().strip().lower()
if not term:
    sys.exit("no term given")
digest = hashlib.sha256(term.encode()).hexdigest()
with open(path, encoding="utf-8") as fh:
    if digest in fh.read():
        sys.exit("already present")
with open(path, "a", encoding="utf-8") as fh:
    fh.write(f"{digest}  {len(term)}\n")
print("added")
