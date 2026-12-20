import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lint"))
import threat_model_gate as gate  # noqa: E402

BASE_TOOLS_YAML = """\
tools:
  - { name: list_open_holds, writes: false }
  - { name: get_hold, writes: false }
  - { name: add_hold_note, writes: true }
"""

BASE_STAGES_YAML = """\
stages:
  - { name: credit, enabled: true, skill: hold-desk-credit }
  - { name: pricing, enabled: true, skill: hold-desk-pricing }
  - { name: inventory, enabled: false }
"""

BASE_SKILL_YAML = """\
apiVersion: registry.platform-all-the-things/v1
kind: Skill
metadata:
  name: hold-desk-credit
  version: 0.1.0
spec:
  stage: credit
  tools:
    - list_open_holds
    - get_hold
"""

VALID_CHECKLIST = """\
# Threat Model Checklist: PR-404

## Metadata

- Change-ID: PR-404
- Scope: release-platform-registry write tool addition
- Trigger: write-tool
- Author: platform-engineer
- Security-CODEOWNER-Review: @Platform-all-the-things/security (status: approved, reviewer: sec-reviewer)

## STRIDE Analysis

- [x] **Spoofing**: All callers present OIDC JWT plus SPIFFE SVID verified at gateway; spoofed headers stripped.
- [x] **Tampering**: Tool schemas and skill prompt digests are validated fail-closed in CI and at startup.
- [x] **Repudiation**: Every invocation logs correlation_id, caller sub/act, tool name, and payload SHA-256 hash.
- [x] **Information Disclosure**: Data-classification policy enforces User intersect Agent clearance and drops unlabeled fields.
- [x] **Denial of Service**: Skill guardrails cap maxToolCalls at 8 and LiteLLM enforces per-day spend budgets.
- [x] **Elevation of Privilege**: Write tools stay separated from release authority; tier-1 kill switch revokes write grants immediately.

## OWASP LLM and Agentic Analysis

- [x] **LLM01 Prompt Injection**: ERP note text is treated as untrusted data and never decides authorization boundaries.
- [x] **LLM02 Sensitive Information Disclosure**: Restricted fields are masked by the MCP PDP before reaching LLM context.
- [x] **LLM06 Excessive Agency**: Write operations require explicit human approval in UI and remain scoped by ToolGrant.
- [x] **LLM07 System Prompt Integrity**: Prompt markdown checksums are pinned and tampered prompts are refused before execution.
- [x] **ASI01 Agentic Goal Hijack and Tool Misuse**: Tool arguments are schema-validated and bounded by kill-switch controls.
- [x] **ASI02 Identity and Confused-Deputy Prevention**: Delegated RFC 8693 actor tokens enforce region ABAC and caller entitlements.

## Security CODEOWNER Sign-Off

- [x] Security CODEOWNER review (@Platform-all-the-things/security): Verified STRIDE, OWASP LLM/Agentic controls, and kill-switch coverage.
"""


class ThreatModelGateUnitTests(unittest.TestCase):
    def test_template_itself_is_refused_as_incomplete(self):
        template_path = os.path.join(
            os.path.dirname(__file__), "..", "templates", "threat-model-checklist.md"
        )
        with open(template_path, encoding="utf-8") as fh:
            text = fh.read()
        problems = gate.validate_checklist(text)
        self.assertTrue(problems, "Blank template must be refused as incomplete")

    def test_valid_checklist_passes(self):
        self.assertEqual(gate.validate_checklist(VALID_CHECKLIST), [])

    def test_read_only_tool_change_does_not_trigger(self):
        head_tools = BASE_TOOLS_YAML + "  - { name: get_shipment_status, writes: false }\n"
        triggers, checklists, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML},
            {"tools.yaml": head_tools},
            ["tools.yaml"],
        )
        self.assertEqual(triggers, [])
        self.assertEqual(checklists, [])
        self.assertEqual(problems, [])

    def test_write_tool_without_checklist_is_refused(self):
        head_tools = BASE_TOOLS_YAML + "  - { name: update_credit_flag, writes: true }\n"
        triggers, _, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML},
            {"tools.yaml": head_tools},
            ["tools.yaml"],
        )
        self.assertTrue(any("update_credit_flag" in t for t in triggers))
        self.assertTrue(problems)

    def test_flipping_tool_to_write_without_checklist_is_refused(self):
        head_tools = BASE_TOOLS_YAML.replace(
            "{ name: get_hold, writes: false }", "{ name: get_hold, writes: true }"
        )
        triggers, _, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML},
            {"tools.yaml": head_tools},
            ["tools.yaml"],
        )
        self.assertTrue(any("get_hold" in t for t in triggers))
        self.assertTrue(problems)

    def test_write_tool_with_completed_checklist_passes(self):
        head_tools = BASE_TOOLS_YAML + "  - { name: update_credit_flag, writes: true }\n"
        triggers, checklists, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML},
            {
                "tools.yaml": head_tools,
                "docs/threat-models/pr-404.md": VALID_CHECKLIST,
            },
            ["tools.yaml", "docs/threat-models/pr-404.md"],
        )
        self.assertTrue(triggers)
        self.assertEqual(checklists, ["docs/threat-models/pr-404.md"])
        self.assertEqual(problems, [])

    def test_write_toolgrant_manifest_without_checklist_is_refused(self):
        grant_yaml = """\
apiVersion: security.platform-all-the-things/v1alpha1
kind: ToolGrant
metadata:
  name: credit-write-grant
spec:
  writes: true
  tools:
    - add_hold_note
"""
        triggers, _, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML},
            {"tools.yaml": BASE_TOOLS_YAML, "grants/credit-write.yaml": grant_yaml},
            ["grants/credit-write.yaml"],
        )
        self.assertTrue(any("write-tool-grant" in t for t in triggers))
        self.assertTrue(problems)

    def test_skill_adding_write_tool_grant_without_checklist_is_refused(self):
        head_skill = BASE_SKILL_YAML + "    - add_hold_note\n"
        triggers, _, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML, "skills/credit/skill.yaml": BASE_SKILL_YAML},
            {"tools.yaml": BASE_TOOLS_YAML, "skills/credit/skill.yaml": head_skill},
            ["skills/credit/skill.yaml"],
        )
        self.assertTrue(any("add_hold_note" in t for t in triggers))
        self.assertTrue(problems)

    def test_new_stage_in_stages_yaml_without_checklist_is_refused(self):
        head_stages = BASE_STAGES_YAML.replace(
            "{ name: inventory, enabled: false }",
            "{ name: inventory, enabled: true, skill: hold-desk-inventory }",
        )
        triggers, _, problems = gate.evaluate_pr(
            {"stages.yaml": BASE_STAGES_YAML},
            {"stages.yaml": head_stages},
            ["stages.yaml"],
        )
        self.assertTrue(any("inventory" in t for t in triggers))
        self.assertTrue(problems)

    def test_new_stage_with_valid_checklist_passes(self):
        head_stages = BASE_STAGES_YAML + "  - { name: collections, enabled: false }\n"
        triggers, _, problems = gate.evaluate_pr(
            {"stages.yaml": BASE_STAGES_YAML},
            {
                "stages.yaml": head_stages,
                "docs/threat-models/new-stage.md": VALID_CHECKLIST,
            },
            ["stages.yaml", "docs/threat-models/new-stage.md"],
        )
        self.assertTrue(any("collections" in t for t in triggers))
        self.assertEqual(problems, [])

    def test_incomplete_checklist_unchecked_box_refused(self):
        broken = VALID_CHECKLIST.replace("- [x] **Tampering**:", "- [ ] **Tampering**:")
        problems = gate.validate_checklist(broken)
        self.assertTrue(any("unchecked" in p for p in problems))
        self.assertTrue(any("Tampering" in p for p in problems))

    def test_incomplete_checklist_placeholder_refused(self):
        broken = VALID_CHECKLIST.replace(
            "Restricted fields are masked by the MCP PDP before reaching LLM context.",
            "TODO fill in later",
        )
        problems = gate.validate_checklist(broken)
        self.assertTrue(any("LLM02" in p for p in problems))

    def test_missing_owasp_item_refused(self):
        broken = "\n".join(
            line for line in VALID_CHECKLIST.splitlines() if "ASI02" not in line
        )
        problems = gate.validate_checklist(broken)
        self.assertTrue(any("ASI02" in p for p in problems))

    def test_missing_security_codeowner_marker_refused(self):
        broken = "\n".join(
            line
            for line in VALID_CHECKLIST.splitlines()
            if "Security-CODEOWNER-Review" not in line
        )
        problems = gate.validate_checklist(broken)
        self.assertTrue(any("Security-CODEOWNER-Review" in p for p in problems))

    def test_pending_security_codeowner_marker_refused(self):
        broken = VALID_CHECKLIST.replace("status: approved", "status: pending")
        problems = gate.validate_checklist(broken)
        self.assertTrue(any("status: approved" in p for p in problems))

    def test_wrong_security_owner_refused(self):
        broken = VALID_CHECKLIST.replace(
            "@Platform-all-the-things/security",
            "@Platform-all-the-things/frontend",
        )
        problems = gate.validate_checklist(broken)
        self.assertTrue(any("@Platform-all-the-things/security" in p for p in problems))

    def test_editing_template_file_does_not_count_as_pr_checklist(self):
        head_tools = BASE_TOOLS_YAML + "  - { name: mutate_hold, writes: true }\n"
        _, checklists, problems = gate.evaluate_pr(
            {"tools.yaml": BASE_TOOLS_YAML},
            {
                "tools.yaml": head_tools,
                "templates/threat-model-checklist.md": VALID_CHECKLIST,
            },
            ["tools.yaml", "templates/threat-model-checklist.md"],
        )
        self.assertEqual(checklists, [])
        self.assertTrue(problems)

    def test_pr_reviews_json_verification(self):
        with tempfile.TemporaryDirectory() as d:
            approved_path = os.path.join(d, "approved.json")
            with open(approved_path, "w", encoding="utf-8") as fh:
                json.dump([{"user": {"login": "sec-lead"}, "state": "APPROVED"}], fh)
            self.assertEqual(
                gate.validate_pr_reviews(approved_path, required_reviewers=["sec-lead"]),
                [],
            )
            commented_path = os.path.join(d, "commented.json")
            with open(commented_path, "w", encoding="utf-8") as fh:
                json.dump([{"user": {"login": "sec-lead"}, "state": "COMMENTED"}], fh)
            self.assertTrue(gate.validate_pr_reviews(commented_path))


if __name__ == "__main__":
    unittest.main()
