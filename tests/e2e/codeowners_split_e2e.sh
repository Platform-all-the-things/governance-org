#!/usr/bin/env bash
# End-to-end tests for capability row 4.1 doable slice (CODEOWNERS split proposal + lint).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LINT="$ROOT/lint/check_codeowners_split.py"
PROPOSAL="$ROOT/docs/proposals/codeowners-split.yaml"
DOC="$ROOT/docs/proposals/codeowners-split.md"
PROFILES="$ROOT/config/profiles.yaml"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> Positive: shipped proposal validates against config/profiles.yaml and docs proposal"
python3 "$LINT" check-proposal "$PROPOSAL" --profiles "$PROFILES" --doc "$DOC"
echo "ok   pass   shipped CODEOWNERS split proposal"

expect_refuse() {
  local label="$1"
  shift
  if python3 "$LINT" "$@"; then
    echo "FAIL refuse $label (expected non-zero exit)"
    exit 1
  else
    echo "ok   refuse $label"
  fi
}

echo "==> Negative 1: proposal missing a repo profile (release) is refused"
python3 - "$PROPOSAL" "$TMP/missing-profile.yaml" <<'PY'
import sys, yaml
with open(sys.argv[1], encoding="utf-8") as fh:
    data = yaml.safe_load(fh)
del data["profiles"]["release"]
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    yaml.safe_dump(data, fh)
PY
expect_refuse "missing repo profile (release)" \
  check-proposal "$TMP/missing-profile.yaml" --profiles "$PROFILES"

echo "==> Negative 2: sensitive path tools.yaml owned only by ai-engineering (no security/platform) is refused"
cat > "$TMP/bad-tools.codeowners" <<'EOF'
* @Platform-all-the-things/ai-engineering
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/ai-engineering
data-classification.yaml @Platform-all-the-things/security
/.github/workflows/ @Platform-all-the-things/platform-foundation
EOF
expect_refuse "tools.yaml without security or platform review" \
  check-file "$TMP/bad-tools.codeowners"

echo "==> Negative 3: sensitive path data-classification.yaml owned only by backend is refused"
cat > "$TMP/bad-data-class.codeowners" <<'EOF'
* @Platform-all-the-things/backend
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/security
data-classification.yaml @Platform-all-the-things/backend
/.github/workflows/ @Platform-all-the-things/platform-foundation
EOF
expect_refuse "data-classification.yaml without security or platform review" \
  check-file "$TMP/bad-data-class.codeowners"

echo "==> Negative 4: shadowed sensitive paths (catch-all '*' placed last) are refused"
cat > "$TMP/shadowed.codeowners" <<'EOF'
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/security
data-classification.yaml @Platform-all-the-things/security
/.github/workflows/ @Platform-all-the-things/platform-foundation
* @Platform-all-the-things/frontend
EOF
expect_refuse "shadowed sensitive paths overridden by trailing '*'" \
  check-file "$TMP/shadowed.codeowners"

echo "==> Negative 5: individual user handle instead of discipline team is refused"
cat > "$TMP/personal.codeowners" <<'EOF'
* @someone-personal
/policy/ @Platform-all-the-things/security
tools.yaml @Platform-all-the-things/security
data-classification.yaml @Platform-all-the-things/security
/.github/workflows/ @Platform-all-the-things/platform-foundation
EOF
expect_refuse "individual handle instead of org discipline team" \
  check-file "$TMP/personal.codeowners"

echo "codeowners-split e2e: ok"
