#!/usr/bin/env python3
"""Check that a repository carries the Apache-2.0 licence file.
Usage: check_licence.py [root]
"""
import os
import sys


def check(root):
    path = os.path.join(root, "LICENSE")
    if not os.path.isfile(path):
        return ["LICENSE file is missing"]
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if "Apache License" not in text or "Version 2.0" not in text:
        return ["LICENSE is not the Apache License 2.0"]
    return []


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    problems = check(root)
    for p in problems:
        print(f"licence: {p}")
    print("licence: FAIL" if problems else "licence: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
