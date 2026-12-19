#!/usr/bin/env python3
"""Check a repository name against the naming grammar.

<profile>-<subject>[-<function>], lowercase kebab-case, at most four segments.
Usage: check_repo_name.py <name> [<name> ...]
"""
import re
import sys

PROFILES = ("release", "foundation", "tooling", "governance", "sandbox")
SEGMENT = r"[a-z][a-z0-9]*"
GENERIC = re.compile(rf"^({'|'.join(PROFILES)})(-{SEGMENT}){{1,3}}$")
RELEASE_SUBJECT = re.compile(
    r"^release-(platform-[a-z][a-z0-9]*|app-[a-z][a-z0-9]*|client-[a-z][a-z0-9]*-[a-z][a-z0-9]*)$"
)


def profile_of(name):
    return name.split("-", 1)[0]


def check(name):
    """Return a list of problems (empty means the name is valid)."""
    problems = []
    if name != name.lower():
        problems.append("must be lowercase")
    if not GENERIC.match(name):
        problems.append(
            "must match <profile>-<subject>[-<function>] with profile in "
            + "/".join(PROFILES) + ", kebab-case, at most four segments"
        )
    elif name.startswith("release-") and not RELEASE_SUBJECT.match(name):
        problems.append("release subject must be platform-<area>, app-<function> or client-<client>-<function>")
    return problems


def main(argv):
    names = argv[1:]
    if not names:
        print("usage: check_repo_name.py <name> [<name> ...]")
        return 2
    failed = False
    for name in names:
        problems = check(name)
        if problems:
            failed = True
            print(f"{name}: INVALID - " + "; ".join(problems))
        else:
            print(f"{name}: ok (profile {profile_of(name)})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
