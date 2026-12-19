import hashlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lint"))
import baseline_scan  # noqa: E402
import check_licence  # noqa: E402
import check_repo_name  # noqa: E402
import forbidden_terms  # noqa: E402


def entries_for(*terms):
    return {hashlib.sha256(t.encode()).hexdigest(): len(t) for t in terms}


class RepoNameTests(unittest.TestCase):
    def test_valid_names(self):
        for name in ["release-app-triage", "release-platform-gateway", "release-client-acme-reports",
                     "foundation-cluster", "foundation-observability", "tooling-experiments",
                     "governance-org", "sandbox-pursuit"]:
            self.assertEqual(check_repo_name.check(name), [], name)

    def test_invalid_names(self):
        for name in ["MyRepo", "app-triage", "release-triage", "release-app", "foundation",
                     "release-platform-a-b-c", "unknown-thing", "release_app_triage", "sandbox-"]:
            self.assertNotEqual(check_repo_name.check(name), [], name)


class ForbiddenTermTests(unittest.TestCase):
    def test_substring_and_word_rules(self):
        entries = entries_for("longterm", "abc")
        self.assertTrue(forbidden_terms.find_matches("prefix-LongTerm-suffix", entries))
        self.assertTrue(forbidden_terms.find_matches("an abc here", entries))
        self.assertFalse(forbidden_terms.find_matches("alphabet", entries))

    def test_scan_directory(self):
        entries = entries_for("longterm")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ok.md"), "w") as f:
                f.write("clean text")
            with open(os.path.join(d, "bad.md"), "w") as f:
                f.write("this has LONGTERM in it")
            problems = forbidden_terms.scan(d, entries)
        self.assertEqual([p[0] for p in problems], ["bad.md"])

    def test_repo_itself_is_clean(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        self.assertEqual(forbidden_terms.scan(root, forbidden_terms.load_hashes()), [])


class BaselineScanTests(unittest.TestCase):
    def test_canary_detected(self):
        canary = "DEMO-" + "CANARY-" + "A1B2C3D4E5F6G7H8"
        self.assertIn("demo canary", baseline_scan.scan_text("x = " + canary))

    def test_clean_text(self):
        self.assertEqual(baseline_scan.scan_text("nothing to see"), [])


class LicenceTests(unittest.TestCase):
    def test_missing_and_present(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(check_licence.check(d))
            with open(os.path.join(d, "LICENSE"), "w") as f:
                f.write("Apache License\nVersion 2.0, January 2004")
            self.assertEqual(check_licence.check(d), [])


if __name__ == "__main__":
    unittest.main()
