#!/usr/bin/env python3
"""Lint Architecture Decision Records (ADRs) under docs/adr.

Enforces:
- Filename format: (SEC-ADR|ADR)-<num>-<kebab-slug>.md (ignoring README.md / index.md)
- Heading format: # <ID>: <Title> matching the filename ID
- No duplicate ADR IDs across files
- Required non-empty H2 sections: Status, Context, Decision, Consequences
- Valid status value (Proposed, Accepted, Deprecated, Superseded)
- Rejects legacy unrenamed D-1..D-6 gate IDs as ADR identifiers
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

FILENAME_RE = re.compile(r"^(?P<id>(?:SEC-ADR|ADR)-[1-9][0-9]*)-[a-z0-9][a-z0-9-]*\.md$")
HEADING_RE = re.compile(r"^#\s+(?P<id>[A-Za-z]+(?:-[A-Za-z]+)*-[0-9]+)\s*:\s*(?P<title>.+?)\s*$")
LEGACY_GATE_RE = re.compile(r"^D-[1-9][0-9]*$", re.IGNORECASE)
H2_RE = re.compile(r"^##\s+(?P<name>.+?)\s*$")

REQUIRED_SECTIONS = ("status", "context", "decision", "consequences")
VALID_STATUSES = {"proposed", "accepted", "deprecated", "superseded"}
IGNORED_FILENAMES = {"README.md", "index.md"}


def parse_sections(text: str) -> tuple[str | None, dict[str, list[str]]]:
    """Return (first_h1_line, map of lowercase H2 name -> body lines)."""
    h1: str | None = None
    sections: dict[str, list[str]] = {}
    current: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if h1 is None and line.startswith("# "):
            h1 = line
            continue
        m = H2_RE.match(line)
        if m:
            current = m.group("name").strip().lower()
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)

    return h1, sections


def lint_adr_dir(adr_dir: Path) -> list[str]:
    errors: list[str] = []
    if not adr_dir.is_dir():
        return [f"ADR directory does not exist: {adr_dir}"]

    md_files = sorted(
        p for p in adr_dir.iterdir()
        if p.is_file() and p.suffix.lower() == ".md" and p.name not in IGNORED_FILENAMES
    )
    if not md_files:
        return [f"No ADR files found in {adr_dir}"]

    seen_ids: dict[str, str] = {}

    for path in md_files:
        rel = path.name
        text = path.read_text(encoding="utf-8")
        h1, sections = parse_sections(text)

        fn_match = FILENAME_RE.match(rel)
        file_id: str | None = None
        if fn_match:
            file_id = fn_match.group("id")
        else:
            errors.append(
                f"{rel}: filename must match (SEC-ADR|ADR)-<n>-<kebab-slug>.md"
            )

        heading_id: str | None = None
        if h1 is None:
            errors.append(f"{rel}: missing H1 title heading '# <ID>: <Title>'")
        else:
            hm = HEADING_RE.match(h1)
            if not hm:
                errors.append(f"{rel}: H1 heading must match '# <ID>: <Title>' (got {h1!r})")
            else:
                heading_id = hm.group("id")
                if LEGACY_GATE_RE.match(heading_id):
                    errors.append(
                        f"{rel}: legacy gate ID {heading_id!r} must be renamed to SEC-ADR-<n>"
                    )
                elif file_id and heading_id != file_id:
                    errors.append(
                        f"{rel}: heading ID {heading_id!r} does not match filename ID {file_id!r}"
                    )

        canonical_id = (heading_id or file_id or "").upper()
        if canonical_id:
            if canonical_id in seen_ids:
                errors.append(
                    f"{rel}: duplicate ADR ID {canonical_id!r} (already defined in {seen_ids[canonical_id]})"
                )
            else:
                seen_ids[canonical_id] = rel

        for req in REQUIRED_SECTIONS:
            if req not in sections:
                errors.append(f"{rel}: missing required section '## {req.capitalize()}'")
            else:
                body = "\n".join(line.strip() for line in sections[req] if line.strip())
                if not body:
                    errors.append(f"{rel}: required section '## {req.capitalize()}' is empty")
                elif req == "status":
                    first_token = body.splitlines()[0].strip().rstrip(".").lower()
                    if first_token not in VALID_STATUSES:
                        errors.append(
                            f"{rel}: invalid status {body.splitlines()[0]!r}; "
                            f"expected one of {sorted(VALID_STATUSES)}"
                        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint ADR markdown files.")
    parser.add_argument(
        "adr_dir",
        nargs="?",
        default="docs/adr",
        help="Path to the ADR directory (default: docs/adr)",
    )
    args = parser.parse_args(argv)
    errors = lint_adr_dir(Path(args.adr_dir))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: ADR lint passed for {args.adr_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
