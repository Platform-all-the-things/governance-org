#!/usr/bin/env bash
# End-to-end tests for capability row S3.3 / A3 (threat-model PR gate).
# Creates a temporary git repository and replays realistic PR diffs (base..head)
# for both happy paths and required refusals.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GATE="$ROOT/lint/threat_model_gate.py"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

REPO="$TMP/sample-registry"
mkdir -p "$REPO/skills/credit" "$REPO/docs/threat-models" "$REPO/grants"
git -C "$REPO" init -q -b main
git -C "$REPO" config user.name "test-bot"
git -C "$REPO" config user.email "test-bot@example.invalid"

cat > "$REPO/tools.yaml" <<'EOF'
tools:
  - { name: list_open_holds, writes: false }
  - { name: get_hold, writes: false }
  - { name: add_hold_note, writes: true }
EOF

cat > "$REPO/stages.yaml" <<'EOF'
stages:
  - { name: credit, enabled: true, skill: hold-desk-credit }
  - { name: pricing, enabled: true, skill: hold-desk-pricing }
  - { name: inventory, enabled: false }
EOF

cat > "$REPO/skills/credit/skill.yaml" <<'EOF'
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
EOF

git -C "$REPO" add .
git -C "$REPO" commit -q -m "initial baseline"
BASE_SHA="$(git -C "$REPO" rev-parse HEAD)"

write_valid_checklist() {
  local target="$1"
  mkdir -p "$(dirname "$target")"
  cat > "$target" <<'EOF'
# Threat Model Checklist: Change-101

## Metadata

- Change-ID: Change-101
- Scope: release-platform-registry agentic write surface
- Trigger: write-tool
- Author: engineer-one
- Security-CODEOWNER-Review: @Platform-all-the-things/security (status: approved, reviewer: sec-owner)

## STRIDE Analysis

- [x] **Spoofing**: OIDC JWT and SPIFFE SVID verified at edge gateway; forged forwarding headers are stripped.
- [x] **Tampering**: Schema validation and SHA-256 prompt/manifest checksums enforce fail-closed integrity.
- [x] **Repudiation**: Structured hash-only audit records log correlation_id, actor identity, and decision outcome.
- [x] **Information Disclosure**: Data-classification PDP computes User intersect Agent clearance and masks restricted fields.
- [x] **Denial of Service**: Tool-call caps (maxToolCalls=8) and LiteLLM spend ceilings bound agent loops.
- [x] **Elevation of Privilege**: Write tools cannot release holds; human approval and tier-1 kill switch remain enforced.

## OWASP LLM and Agentic Analysis

- [x] **LLM01 Prompt Injection**: Untrusted ERP notes are sanitized and never drive deterministic policy evaluation.
- [x] **LLM02 Sensitive Information Disclosure**: Unlabeled and restricted fields are dropped before LLM prompt assembly.
- [x] **LLM06 Excessive Agency**: Separate write grant with explicit human approval gate prevents autonomous hold release.
- [x] **LLM07 System Prompt Integrity**: Prompt templates are versioned in git with startup checksum verification.
- [x] **ASI01 Agentic Goal Hijack and Tool Misuse**: Strict JSON schema input checks and revocable grants constrain calls.
- [x] **ASI02 Identity and Confused-Deputy Prevention**: RFC 8693 actor delegation preserves caller region ABAC boundaries.

## Security CODEOWNER Sign-Off

- [x] Security CODEOWNER review (@Platform-all-the-things/security): Approved after verifying STRIDE, OWASP, and kill-switch coverage.
EOF
}

expect_pass() {
  local label="$1"
  local branch="$2"
  if python3 "$GATE" check-git --repo "$REPO" --base "$BASE_SHA" --head "$branch"; then
    echo "ok   pass   $label"
  else
    echo "FAIL pass   $label (expected exit 0)"
    exit 1
  fi
}

expect_refuse() {
  local label="$1"
  local branch="$2"
  if python3 "$GATE" check-git --repo "$REPO" --base "$BASE_SHA" --head "$branch"; then
    echo "FAIL refuse $label (expected non-zero exit)"
    exit 1
  else
    echo "ok   refuse $label"
  fi
}

# 1. Happy path: read-only tool added in tools.yaml -> no checklist needed
git -C "$REPO" checkout -q -b pr-readonly "$BASE_SHA"
echo '  - { name: get_invoice_summary, writes: false }' >> "$REPO/tools.yaml"
git -C "$REPO" commit -q -am "add read-only tool"
expect_pass "read-only tool in tools.yaml passes without checklist" pr-readonly

# 2. Negative: PR touching tools.yaml write tool WITHOUT checklist -> REFUSED
git -C "$REPO" checkout -q -b pr-write-tool-no-checklist "$BASE_SHA"
echo '  - { name: update_hold_priority, writes: true }' >> "$REPO/tools.yaml"
git -C "$REPO" commit -q -am "add write tool without checklist"
expect_refuse "tools.yaml write tool without checklist" pr-write-tool-no-checklist

# 3. Negative: PR touching tools.yaml write tool WITH incomplete checklist (unchecked box) -> REFUSED
git -C "$REPO" checkout -q -b pr-write-tool-incomplete "$BASE_SHA"
echo '  - { name: update_hold_priority, writes: true }' >> "$REPO/tools.yaml"
write_valid_checklist "$REPO/docs/threat-models/pr-incomplete.md"
sed -i 's/- \[x\] \*\*Repudiation\*\*/- [ ] **Repudiation**/' "$REPO/docs/threat-models/pr-incomplete.md"
git -C "$REPO" add .
git -C "$REPO" commit -q -am "add write tool with incomplete checklist"
expect_refuse "incomplete checklist (unchecked STRIDE item)" pr-write-tool-incomplete

# 4. Negative: PR with checklist missing Security CODEOWNER approval (status: pending) -> REFUSED
git -C "$REPO" checkout -q -b pr-write-tool-pending-sec "$BASE_SHA"
echo '  - { name: update_hold_priority, writes: true }' >> "$REPO/tools.yaml"
write_valid_checklist "$REPO/docs/threat-models/pr-pending.md"
sed -i 's/status: approved/status: pending/' "$REPO/docs/threat-models/pr-pending.md"
git -C "$REPO" add .
git -C "$REPO" commit -q -am "add write tool with pending security review"
expect_refuse "checklist with pending Security CODEOWNER review" pr-write-tool-pending-sec

# 5. Happy path: PR adding write tool WITH completed checklist + Security CODEOWNER review -> PASSES
git -C "$REPO" checkout -q -b pr-write-tool-ok "$BASE_SHA"
echo '  - { name: update_hold_priority, writes: true }' >> "$REPO/tools.yaml"
write_valid_checklist "$REPO/docs/threat-models/pr-write-tool.md"
git -C "$REPO" add .
git -C "$REPO" commit -q -am "add write tool with complete threat model"
expect_pass "tools.yaml write tool with completed checklist and Security CODEOWNER marker" pr-write-tool-ok

# 6. Negative: PR adding a write ToolGrant manifest without checklist -> REFUSED
git -C "$REPO" checkout -q -b pr-write-grant-no-checklist "$BASE_SHA"
mkdir -p "$REPO/grants"
cat > "$REPO/grants/credit-note-grant.yaml" <<'EOF'
apiVersion: security.platform-all-the-things/v1alpha1
kind: ToolGrant
metadata:
  name: credit-note-write-grant
spec:
  access: write
  tools:
    - add_hold_note
EOF
git -C "$REPO" add .
git -C "$REPO" commit -q -am "add write ToolGrant without checklist"
expect_refuse "write ToolGrant manifest without checklist" pr-write-grant-no-checklist

# 7. Happy path: PR adding a write ToolGrant WITH completed checklist -> PASSES
git -C "$REPO" checkout -q -b pr-write-grant-ok "$BASE_SHA"
mkdir -p "$REPO/grants"
cat > "$REPO/grants/credit-note-grant.yaml" <<'EOF'
apiVersion: security.platform-all-the-things/v1alpha1
kind: ToolGrant
metadata:
  name: credit-note-write-grant
spec:
  access: write
  tools:
    - add_hold_note
EOF
write_valid_checklist "$REPO/docs/threat-models/pr-write-grant.md"
git -C "$REPO" add .
git -C "$REPO" commit -q -am "add write ToolGrant with completed checklist"
expect_pass "write ToolGrant with completed checklist" pr-write-grant-ok

# 8. Negative: PR enabling a new stage in stages.yaml without checklist -> REFUSED
git -C "$REPO" checkout -q -b pr-new-stage-no-checklist "$BASE_SHA"
sed -i 's/{ name: inventory, enabled: false }/{ name: inventory, enabled: true, skill: hold-desk-inventory }/' "$REPO/stages.yaml"
git -C "$REPO" commit -q -am "enable inventory stage without checklist"
expect_refuse "new stage enabled in stages.yaml without checklist" pr-new-stage-no-checklist

# 9. Happy path: PR enabling a new stage WITH completed checklist -> PASSES
git -C "$REPO" checkout -q -b pr-new-stage-ok "$BASE_SHA"
sed -i 's/{ name: inventory, enabled: false }/{ name: inventory, enabled: true, skill: hold-desk-inventory }/' "$REPO/stages.yaml"
write_valid_checklist "$REPO/docs/threat-models/pr-new-stage.md"
git -C "$REPO" add .
git -C "$REPO" commit -q -am "enable inventory stage with completed checklist"
expect_pass "new stage enabled with completed checklist" pr-new-stage-ok

echo "threat-model-gate e2e: ok"
