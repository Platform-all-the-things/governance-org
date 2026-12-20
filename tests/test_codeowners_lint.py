import os, sys, unittest
import yaml
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lint"))
import codeowners_lint as cl

ROOT = os.path.join(os.path.dirname(__file__), "..")
POLICY = yaml.safe_load(open(os.path.join(ROOT, "config", "codeowners-policy.yaml")))
PF, QA = "@Platform-all-the-things/platform-foundation", "@Platform-all-the-things/quality-assurance"
GOOD = open(os.path.join(ROOT, "templates", "CODEOWNERS.template")).read()


def errs(text):
    return cl.lint(text, POLICY)


class CodeownersLintTest(unittest.TestCase):
    def test_template_is_clean(self):
        self.assertEqual(errs(GOOD), [])

    def test_single_catch_all_is_not_split(self):
        out = errs(f"* {PF}\n")
        self.assertTrue(any("not split" in e for e in out))
        self.assertTrue(any("tests/x.py" in e for e in out))

    def test_individual_owner_refused(self):
        self.assertTrue(any("not a team" in e for e in errs(GOOD + "/docs/ @someone\n")))

    def test_email_owner_refused(self):
        self.assertTrue(any("not a team" in e for e in errs(GOOD + "/docs/ dev@example.com\n")))

    def test_unlisted_team_refused(self):
        self.assertTrue(any("not in the allowed teams" in e for e in errs(GOOD + "/docs/ @Platform-all-the-things/interns\n")))

    def test_ownerless_pattern_refused(self):
        self.assertTrue(any("no owner" in e for e in errs(GOOD + "/docs/\n")))

    def test_workflows_taken_over_by_qa_refused(self):
        out = errs(GOOD + f"/.github/workflows/ {QA}\n")
        self.assertTrue(any(".github/workflows/x.yml" in e for e in out))

    def test_later_pattern_overrides_security_owner(self):
        out = errs(GOOD + f"*.rego {QA}\n")
        self.assertTrue(any("policy/rego/x.rego" in e for e in out))

    def test_duplicate_pattern_refused(self):
        self.assertTrue(any("duplicate pattern" in e for e in errs(GOOD + f"/tests/ {PF}\n")))

    def test_codeowners_file_itself_must_be_owned_by_foundation(self):
        out = errs(GOOD + f"/CODEOWNERS {QA}\n")
        self.assertTrue(any(e.startswith("CODEOWNERS:") for e in out))

    def test_matching(self):
        self.assertTrue(cl.matches("/tests/", "tests/a/b.py"))
        self.assertFalse(cl.matches("/tests/", "src/tests/a.py"))
        self.assertTrue(cl.matches("tests/", "src/tests/a.py"))
        self.assertTrue(cl.matches("*.rego", "policy/rego/x.rego"))
        self.assertTrue(cl.matches("/docs/*.md", "docs/a.md"))
        self.assertFalse(cl.matches("/docs/*.md", "docs/sub/a.md"))
        self.assertTrue(cl.matches("/docs/**/a.md", "docs/sub/a.md"))


if __name__ == "__main__":
    unittest.main()
