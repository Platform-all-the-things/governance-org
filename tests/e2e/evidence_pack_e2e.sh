#!/usr/bin/env bash
# Capability 8.3 / S6.2 CLI end-to-end verification for tools/evidence_pack.py:
#  1. Positive: build signed-ready archive with evidence manifest, SBOM placeholder,
#     test results, and approvals, then verify archive + sidecar .sha256.
#  2. Negative: archive with a missing file is refused (exit 1).
#  3. Negative: archive with an altered file is refused (exit 1).
set -euo pipefail
cd "$(dirname "$0")/../.."

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/evidence-manifest.json" <<'JSON'
{
  "schema_version": 1,
  "repo": "release-hold-desk-backend",
  "profile": "release",
  "version": "1.2.0",
  "rc_tag": "rc-1.2.0-1",
  "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "image_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "signoffs": {
    "test": {"by": "qa-reviewer", "at": "2026-12-20T06:00:00Z"},
    "qa": {"by": "release-qa", "at": "2026-12-20T06:10:00Z"},
    "compliance": {"by": "compliance-officer", "at": "2026-12-20T06:20:00Z"}
  }
}
JSON

cat > "$WORK/test-results.json" <<'JSON'
{
  "suite": "hold-desk-ci",
  "passed": 14,
  "failed": 0
}
JSON

echo "=== 1. Positive: build and verify signed-ready auditor evidence pack ==="
python3 tools/evidence_pack.py build \
  --output "$WORK/auditor-pack.tar.gz" \
  --evidence "$WORK/evidence-manifest.json" \
  --sbom-placeholder \
  --test-result "$WORK/test-results.json" \
  --created-at "2026-12-20T07:00:00Z" > "$WORK/build.json"

python3 tools/evidence_pack.py verify \
  "$WORK/auditor-pack.tar.gz" \
  --sha256-file "$WORK/auditor-pack.tar.gz.sha256"

echo "=== 2. Negative: refuse archive with a missing file ==="
python3 - "$WORK/auditor-pack.tar.gz" "$WORK/missing.tar.gz" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as src, tarfile.open(sys.argv[2], "w:gz") as dst:
    for m in src.getmembers():
        if m.name == "tests/test-results.json":
            continue
        dst.addfile(m, src.extractfile(m))
PY
if python3 tools/evidence_pack.py verify "$WORK/missing.tar.gz" > "$WORK/neg-missing.out" 2>&1; then
  cat "$WORK/neg-missing.out"
  echo "FAIL negative test: pack with missing file was NOT refused"
  exit 1
fi
grep -q "missing file in archive" "$WORK/neg-missing.out"
echo "ok   negative test (missing file refused)"

echo "=== 3. Negative: refuse archive with an altered file ==="
python3 - "$WORK/auditor-pack.tar.gz" "$WORK/altered.tar.gz" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as src, tarfile.open(sys.argv[2], "w:gz") as dst:
    for m in src.getmembers():
        data = src.extractfile(m).read()
        if m.name == "tests/test-results.json":
            data = data.replace(b'"failed": 0', b'"failed": 9')
            m.size = len(data)
        dst.addfile(m, io.BytesIO(data))
PY
if python3 tools/evidence_pack.py verify "$WORK/altered.tar.gz" > "$WORK/neg-altered.out" 2>&1; then
  cat "$WORK/neg-altered.out"
  echo "FAIL negative test: pack with altered file was NOT refused"
  exit 1
fi
grep -q "sha256 mismatch" "$WORK/neg-altered.out"
echo "ok   negative test (altered file refused)"

echo "evidence-pack-e2e: ok"
