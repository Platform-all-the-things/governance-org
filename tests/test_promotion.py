import copy
import json
import os
import re
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import evidence_check  # noqa: E402
import profile_gates  # noqa: E402

D = "sha256:" + "a" * 64
GOOD = {
    "schema_version": 1, "repo": "release-app-triage", "profile": "release", "version": "1.2.3",
    "rc_tag": "rc-1.2.3-1", "commit": "b" * 40, "image_digest": D,
    "sbom": {"path": "sbom.json", "sha256": "c" * 64},
    "ai_bom": {"path": "aibom.json", "sha256": "d" * 64},
    "provenance": {"attestation_id": "123", "subject_digest": D},
    "ai_provenance": {"declared": True, "model": "m", "scope": "tests", "review": "human"},
    "eval_results": {"suite": "golden", "pass_rate": 0.9, "threshold": 0.8, "passed": True},
    "signoffs": {"test": {"by": "a", "at": "t"}, "qa": {"by": "b", "at": "t"},
                 "compliance": {"by": "c", "at": "t"}},
    "staging": {"passed": True, "digest": D, "run_id": "9"},
}


class ProfilesTests(unittest.TestCase):
    def setUp(self):
        self.cfg = profile_gates.load()

    def test_shipped_config_is_valid(self):
        self.assertEqual(profile_gates.validate(self.cfg), [])

    def test_release_gates(self):
        promo = self.cfg["profiles"]["release"]["promotion"]
        self.assertEqual(promo["staging"]["environment"], "staging")
        self.assertEqual(promo["staging"]["reviewer_team"], "quality-assurance")
        self.assertEqual(promo["staging"]["signoffs"], ["test", "qa"])
        self.assertEqual(promo["production"]["reviewer_team"], "compliance")
        self.assertEqual(self.cfg["profiles"]["release"]["signoff_mode"], "at-release")

    def test_tag_pattern(self):
        pat = re.compile(self.cfg["profiles"]["release"]["promotion"]["rc"]["tag_pattern"])
        self.assertTrue(pat.match("rc-1.2.3-1"))
        for bad in ["rc-1.2-1", "v1.2.3", "rc-1.2.3", "rc-1.2.3-x", "xrc-1.2.3-1"]:
            self.assertIsNone(pat.match(bad), bad)

    def test_resolve_by_prefix(self):
        for name, prof in [("release-app-triage", "release"), ("foundation-cluster", "foundation"),
                           ("tooling-experiments", "tooling"), ("governance-org", "governance"),
                           ("sandbox-pursuit", "sandbox")]:
            self.assertEqual(profile_gates.resolve(name, self.cfg)[0], prof)

    def test_resolve_rejects_bad_names(self):
        for name in ["app-triage", "release-triage", "Release-app-x", "unknown-thing"]:
            with self.assertRaises(ValueError):
                profile_gates.resolve(name, self.cfg)

    def test_mutations_are_rejected(self):
        def mutate(fn):
            c = copy.deepcopy(self.cfg)
            fn(c)
            return profile_gates.validate(c)
        P = lambda c: c["profiles"]  # noqa: E731
        cases = [
            lambda c: P(c)["release"]["promotion"]["staging"].update(reviewer_team="someone"),
            lambda c: P(c)["release"].update(signoff_mode="whenever"),
            lambda c: P(c)["release"]["promotion"].pop("production"),
            lambda c: P(c)["tooling"]["required_checks"].remove("baseline-scan"),
            lambda c: P(c)["release"]["promotion"]["production"].update(requires_same_digest_passed_staging=False),
            lambda c: P(c)["release"]["promotion"]["rc"]["evidence_required"].append("bogus"),
            lambda c: P(c).pop("sandbox"),
            lambda c: P(c)["foundation"].update(promotion={"rc": {}}),
            lambda c: P(c)["release"]["promotion"]["rc"].update(tag_pattern="^rc-(.*)$"),
            lambda c: P(c)["release"]["promotion"]["rc"].update(checks=["tests"]),
        ]
        for i, fn in enumerate(cases):
            self.assertNotEqual(mutate(fn), [], f"case {i} should be rejected")

    def test_workflows_do_not_use_pull_request_target(self):
        wf = os.path.join(ROOT, ".github", "workflows")
        for f in os.listdir(wf):
            with open(os.path.join(wf, f), encoding="utf-8") as fh:
                self.assertNotIn("pull_request_target", fh.read(), f)

    @staticmethod
    def load_yaml(path):
        import yaml
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)

    def test_workflows_default_to_no_publish_and_dry_run(self):
        wf = os.path.join(ROOT, ".github", "workflows")
        rc = self.load_yaml(os.path.join(wf, "promote-rc.yml"))
        self.assertIs(rc[True]["workflow_call"]["inputs"]["publish"]["default"], False)
        for f in ("promote-staging.yml", "promote-production.yml"):
            d = self.load_yaml(os.path.join(wf, f))
            self.assertIs(d[True]["workflow_call"]["inputs"]["dry_run"]["default"], True, f)

    def test_schema_covers_required_evidence_fields(self):
        with open(os.path.join(ROOT, "schemas", "evidence-manifest.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        promo = self.cfg["profiles"]["release"]["promotion"]
        for stage in promo.values():
            for field in stage["evidence_required"]:
                self.assertIn(field, schema["properties"])
        self.assertEqual(set(schema["properties"]["signoffs"]["properties"]), {"test", "qa", "compliance"})


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.profile = profile_gates.load()["profiles"]["release"]

    def run_check(self, m, stage, mode="at-release", digest=None):
        return evidence_check.check(m, self.profile, stage, mode, digest)

    def test_complete_manifest_passes_every_stage(self):
        for stage in ("rc", "staging", "production"):
            self.assertEqual(self.run_check(GOOD, stage), [], stage)

    def test_each_missing_field_fails(self):
        required = {
            "rc": ["schema_version", "repo", "profile", "version", "rc_tag", "commit", "image_digest",
                   "sbom", "ai_bom", "provenance", "ai_provenance", "eval_results"],
            "staging": ["sbom", "ai_bom", "provenance", "ai_provenance", "eval_results",
                        "signoffs.test", "signoffs.qa"],
            "production": ["staging", "signoffs.test", "signoffs.qa", "signoffs.compliance", "eval_results"],
        }
        for stage, paths in required.items():
            for path in paths:
                m = copy.deepcopy(GOOD)
                cur = m
                parts = path.split(".")
                for p in parts[:-1]:
                    cur = cur[p]
                del cur[parts[-1]]
                errs = self.run_check(m, stage)
                self.assertTrue(any(e.startswith(path + ":") for e in errs), f"{stage}/{path}: {errs}")

    def test_signoff_timing_follows_mode(self):
        m = copy.deepcopy(GOOD)
        del m["signoffs"]["test"], m["signoffs"]["qa"], m["signoffs"]["compliance"]
        self.assertEqual(self.run_check(m, "rc", "at-release"), [])
        self.assertNotEqual(self.run_check(m, "rc", "at-every-merge"), [])
        self.assertNotEqual(self.run_check(m, "staging", "at-release"), [])
        self.assertEqual(self.run_check(m, "staging", "at-every-merge"), [])
        self.assertNotEqual(self.run_check(m, "production", "at-release"), [])

    def test_compliance_not_needed_before_production(self):
        m = copy.deepcopy(GOOD)
        del m["signoffs"]["compliance"]
        self.assertEqual(self.run_check(m, "staging"), [])
        self.assertNotEqual(self.run_check(m, "production"), [])

    def test_bad_values_fail(self):
        def bad(fn, stage="production"):
            m = copy.deepcopy(GOOD)
            fn(m)
            self.assertNotEqual(self.run_check(m, stage), [])
        bad(lambda m: m.update(image_digest="sha256:short"))
        bad(lambda m: m["sbom"].update(sha256="zz"))
        bad(lambda m: m["eval_results"].update(passed=False))
        bad(lambda m: m["eval_results"].update(pass_rate=0.1))
        bad(lambda m: m["ai_provenance"].update(declared=False))
        bad(lambda m: m["ai_provenance"].update(review=""))
        bad(lambda m: m["signoffs"]["qa"].update(by=""))
        bad(lambda m: m.update(commit="abc"))
        bad(lambda m: m["provenance"].update(subject_digest="sha256:" + "e" * 64))
        bad(lambda m: m.update(schema_version=2), "rc")

    def test_production_needs_same_digest_passed_staging(self):
        m = copy.deepcopy(GOOD)
        m["staging"]["digest"] = "sha256:" + "f" * 64
        errs = self.run_check(m, "production")
        self.assertTrue(any("not passed staging" in e for e in errs), errs)
        m = copy.deepcopy(GOOD)
        m["staging"]["passed"] = False
        self.assertNotEqual(self.run_check(m, "production"), [])

    def test_expected_digest_must_match(self):
        self.assertNotEqual(self.run_check(GOOD, "staging", digest="sha256:" + "0" * 64), [])
        self.assertEqual(self.run_check(GOOD, "staging", digest=D), [])

    def test_stamp(self):
        m = evidence_check.stamp({}, ["provenance.attestation_id=42", "staging.passed=true", "x=hello"])
        self.assertEqual(m["provenance"]["attestation_id"], 42)
        self.assertIs(m["staging"]["passed"], True)
        self.assertEqual(m["x"], "hello")
        with self.assertRaises(ValueError):
            evidence_check.stamp({}, ["noequals"])


if __name__ == "__main__":
    unittest.main()
