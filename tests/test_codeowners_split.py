import copy
import os
import sys
import unittest

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lint"))
import check_codeowners_split as linter  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PROPOSAL_YAML = os.path.join(ROOT, "docs", "proposals", "codeowners-split.yaml")
PROPOSAL_DOC = os.path.join(ROOT, "docs", "proposals", "codeowners-split.md")
PROFILES_YAML = os.path.join(ROOT, "config", "profiles.yaml")


def _load_shipped():
    with open(PROPOSAL_YAML, encoding="utf-8") as fh:
        proposal = yaml.safe_load(fh)
    with open(PROFILES_YAML, encoding="utf-8") as fh:
        profiles = yaml.safe_load(fh)
    return proposal, profiles


class CodeownersSplitTests(unittest.TestCase):
    def test_shipped_proposal_and_doc_are_valid(self):
        proposal, profiles = _load_shipped()
        problems = linter.check_proposal(proposal, profiles, doc_path=PROPOSAL_DOC)
        self.assertEqual(problems, [])

    def test_real_codeowners_file_exists_and_passes_the_org_policy(self):
        # KB approved a real .github/CODEOWNERS for this repo (2026-12-24); it must satisfy config/codeowners-policy.yaml.
        path = os.path.join(ROOT, ".github", "CODEOWNERS")
        self.assertTrue(os.path.exists(path))
        import subprocess, sys
        r = subprocess.run([sys.executable, os.path.join(ROOT, "lint", "codeowners_lint.py"), "--codeowners", path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_codeowners_file_that_leaves_workflows_ownerless_is_refused(self):
        import subprocess, sys, tempfile
        with tempfile.NamedTemporaryFile("w", suffix="CODEOWNERS", delete=False) as fh:
            fh.write("* @Platform-all-the-things/quality-assurance\n/.github/workflows/ @Platform-all-the-things/quality-assurance\n")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "lint", "codeowners_lint.py"), "--codeowners", fh.name], capture_output=True, text=True)
        os.unlink(fh.name)
        self.assertNotEqual(r.returncode, 0)

    def test_missing_repo_profile_is_refused(self):
        proposal, profiles = _load_shipped()
        proposal = copy.deepcopy(proposal)
        del proposal["profiles"]["foundation"]
        problems = linter.check_proposal(proposal, profiles)
        self.assertTrue(any("foundation" in p and "missing" in p for p in problems))

    def test_empty_profile_codeowners_is_refused(self):
        proposal, profiles = _load_shipped()
        proposal = copy.deepcopy(proposal)
        proposal["profiles"]["governance"]["codeowners"] = ""
        problems = linter.check_proposal(proposal, profiles)
        self.assertTrue(any("governance" in p for p in problems))

    def test_sensitive_path_without_security_or_platform_review_is_refused(self):
        for bad_path_label, bad_rule in (
            ("policy", "/policy/ @Platform-all-the-things/frontend"),
            ("tools.yaml", "tools.yaml @Platform-all-the-things/ai-engineering"),
            ("data-classification.yaml", "data-classification.yaml @Platform-all-the-things/backend"),
            ("workflows", "/.github/workflows/ @Platform-all-the-things/frontend"),
        ):
            codeowners = "\n".join(
                [
                    "* @Platform-all-the-things/frontend",
                    "/policy/ @Platform-all-the-things/security",
                    "tools.yaml @Platform-all-the-things/security",
                    "data-classification.yaml @Platform-all-the-things/security",
                    "/.github/workflows/ @Platform-all-the-things/platform-foundation",
                    bad_rule,
                ]
            )
            problems, _ = linter.check_codeowners_text(codeowners, label=f"case-{bad_path_label}")
            self.assertTrue(
                any(bad_path_label in p for p in problems),
                f"Expected refusal for {bad_path_label}, got {problems}",
            )

    def test_shadowed_sensitive_path_rule_is_refused(self):
        # Classic CODEOWNERS bug: '*' placed AFTER sensitive paths overrides them (last-match-wins).
        shadowed = """\
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/security
data-classification.yaml @Platform-all-the-things/security
/.github/workflows/ @Platform-all-the-things/platform-foundation
* @Platform-all-the-things/frontend
"""
        problems, _ = linter.check_codeowners_text(shadowed, label="shadowed")
        for category in ("policy", "tools.yaml", "data-classification.yaml", "workflows"):
            self.assertTrue(
                any(category in p for p in problems),
                f"Expected shadowed {category} refusal, got {problems}",
            )

    def test_personal_handle_and_unknown_team_are_refused(self):
        bad_personal = """\
* @engineer-one
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/security
data-classification.yaml @Platform-all-the-things/security
/.github/workflows/ @Platform-all-the-things/platform-foundation
"""
        problems, _ = linter.check_codeowners_text(bad_personal, label="personal")
        self.assertTrue(any("not an individual user" in p for p in problems))

        bad_team = bad_personal.replace("@engineer-one", "@Platform-all-the-things/random-team")
        problems, _ = linter.check_codeowners_text(bad_team, label="unknown-team")
        self.assertTrue(any("not an approved discipline team" in p for p in problems))

    def test_missing_discipline_team_in_proposal_is_refused(self):
        proposal, profiles = _load_shipped()
        proposal = copy.deepcopy(proposal)
        proposal["discipline_teams"].remove("ai-engineering")
        problems = linter.check_proposal(proposal, profiles)
        self.assertTrue(any("ai-engineering" in p for p in problems))

    def test_monolithic_single_team_split_is_refused(self):
        proposal, profiles = _load_shipped()
        proposal = copy.deepcopy(proposal)
        monolith_co = """\
* @Platform-all-the-things/platform-foundation
/policy/ @Platform-all-the-things/security @Platform-all-the-things/platform-foundation
tools.yaml @Platform-all-the-things/security @Platform-all-the-things/platform-foundation
data-classification.yaml @Platform-all-the-things/security @Platform-all-the-things/platform-foundation
/.github/workflows/ @Platform-all-the-things/platform-foundation @Platform-all-the-things/security
"""
        for entry in proposal["repositories"].values():
            entry["codeowners"] = monolith_co
        problems = linter.check_proposal(proposal, profiles)
        self.assertTrue(any("unused" in p or "monolithic" in p for p in problems))

    def test_missing_catchall_rule_is_refused(self):
        no_star = """\
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/security
data-classification.yaml @Platform-all-the-things/security
/.github/workflows/ @Platform-all-the-things/platform-foundation
"""
        problems, _ = linter.check_codeowners_text(no_star, label="no-star")
        self.assertTrue(any("catch-all" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
