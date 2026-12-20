"""Unit tests for lint/adr_lint.py (row 12: SEC-ADR-1..6 and docs lint)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from lint.adr_lint import lint_adr_dir

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_ADR = """# SEC-ADR-1: Sample Decision

## Status

Accepted

## Context

Why this decision is needed.

## Decision

What we decided.

## Consequences

Trade-offs and follow-ups.
"""


class AdrLintTests(unittest.TestCase):
    def test_repo_sec_adrs_pass_and_cover_1_through_6(self) -> None:
        adr_dir = REPO_ROOT / "docs" / "adr"
        errors = lint_adr_dir(adr_dir)
        self.assertEqual(errors, [])

        names = [p.name for p in adr_dir.glob("SEC-ADR-*.md")]
        for n in range(1, 7):
            self.assertTrue(
                any(name.startswith(f"SEC-ADR-{n}-") for name in names),
                f"Expected SEC-ADR-{n} file in {adr_dir}",
            )

    def test_negative_duplicate_adr_ids_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "SEC-ADR-1-first.md").write_text(VALID_ADR, encoding="utf-8")
            (d / "SEC-ADR-1-duplicate.md").write_text(VALID_ADR, encoding="utf-8")
            errors = lint_adr_dir(d)
            self.assertTrue(any("duplicate ADR ID" in e for e in errors), errors)

    def test_negative_missing_required_sections_rejected(self) -> None:
        for missing in ("Status", "Context", "Decision", "Consequences"):
            with self.subTest(missing=missing):
                with tempfile.TemporaryDirectory() as tmp:
                    d = Path(tmp)
                    content = VALID_ADR.replace(f"## {missing}", "## Other")
                    (d / "SEC-ADR-1-sample.md").write_text(content, encoding="utf-8")
                    errors = lint_adr_dir(d)
                    self.assertTrue(
                        any(f"missing required section '## {missing}'" in e for e in errors),
                        errors,
                    )

    def test_negative_empty_section_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            content = VALID_ADR.replace("What we decided.", "")
            (d / "SEC-ADR-1-sample.md").write_text(content, encoding="utf-8")
            errors = lint_adr_dir(d)
            self.assertTrue(
                any("required section '## Decision' is empty" in e for e in errors),
                errors,
            )

    def test_negative_invalid_status_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            content = VALID_ADR.replace("Accepted", "PendingReview")
            (d / "SEC-ADR-1-sample.md").write_text(content, encoding="utf-8")
            errors = lint_adr_dir(d)
            self.assertTrue(any("invalid status" in e for e in errors), errors)

    def test_negative_legacy_gate_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            content = VALID_ADR.replace("# SEC-ADR-1:", "# D-1:")
            (d / "D-1-tenant-isolation.md").write_text(content, encoding="utf-8")
            errors = lint_adr_dir(d)
            self.assertTrue(any("legacy gate ID" in e for e in errors), errors)
            self.assertTrue(any("filename must match" in e for e in errors), errors)

    def test_negative_heading_filename_id_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            content = VALID_ADR.replace("# SEC-ADR-1:", "# SEC-ADR-2:")
            (d / "SEC-ADR-1-sample.md").write_text(content, encoding="utf-8")
            errors = lint_adr_dir(d)
            self.assertTrue(any("does not match filename ID" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
