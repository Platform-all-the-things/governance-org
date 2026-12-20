#!/usr/bin/env bash
# Workflow-level run of the promotion gates through the same CLI the promote-*.yml
# workflows call. Walks one candidate rc -> staging -> production, then proves the
# bad paths are refused (each negative case must exit non-zero with a reason).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
EV="python3 $ROOT/tools/evidence_check.py"
CFG="$ROOT/config/profiles.yaml"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
D="sha256:$(printf 'a%.0s' $(seq 64))"
OTHER="sha256:$(printf 'e%.0s' $(seq 64))"
fail=0
pass() { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fail=1; }
expect_ok()  { local n=$1; shift; if "$@" >"$W/out" 2>&1; then pass "$n"; else bad "$n"; cat "$W/out"; fi; }
expect_ref() { local n=$1 want=$2; shift 2; if "$@" >"$W/out" 2>&1; then bad "$n (accepted, should refuse)"; else grep -q "$want" "$W/out" && pass "$n" || { bad "$n (refused for wrong reason)"; cat "$W/out"; }; fi; }
chk() { $EV check "$1" --stage "$2" --config "$CFG" ${3:+--digest "$3"}; }

M="$W/m.json"
cat > "$M" <<JSON
{"schema_version":1,"repo":"release-app-triage","profile":"release","version":"1.2.3","rc_tag":"rc-1.2.3-1",
 "commit":"$(printf 'b%.0s' $(seq 40))","image_digest":"$D",
 "sbom":{"path":"sbom.json","sha256":"$(printf 'c%.0s' $(seq 64))"},
 "ai_bom":{"path":"aibom.json","sha256":"$(printf 'd%.0s' $(seq 64))"},
 "provenance":{"attestation_id":"1","subject_digest":"$D"},
 "ai_provenance":{"declared":true,"model":"m","scope":"tests","review":"human"},
 "eval_results":{"suite":"golden","pass_rate":0.9,"threshold":0.8,"passed":true}}
JSON
cp "$M" "$W/orig.json"

echo "== happy path =="
expect_ok "rc evidence complete" chk "$M" rc "$D"
expect_ref "staging refused before any sign-off" "signoffs" chk "$M" staging "$D"
$EV stamp "$M" 'signoffs.test={"by":"qa-user","at":"2026-01-01T00:00:00Z"}' 'signoffs.qa={"by":"qa-user","at":"2026-01-01T00:00:00Z"}'
expect_ok "staging passes with test+qa sign-off" chk "$M" staging "$D"
expect_ref "production refused before staging passed" "staging" chk "$M" production "$D"
$EV stamp "$M" "staging.passed=true" "staging.digest=$D" 'staging.run_id="9"'
expect_ref "production refused without compliance sign-off" "signoffs.compliance" chk "$M" production "$D"
$EV stamp "$M" 'signoffs.compliance={"by":"comp","at":"2026-01-01T00:00:00Z"}'
expect_ok "production passes with all sign-offs" chk "$M" production "$D"

echo "== negative: no unapproved release =="
expect_ref "different image digest than the one approved" "does not match expected" chk "$M" production "$OTHER"
cp "$M" "$W/swap.json"; $EV stamp "$W/swap.json" "image_digest=$OTHER" "provenance.subject_digest=$OTHER"
expect_ref "digest that never passed staging" "has not passed staging" chk "$W/swap.json" production "$OTHER"
cp "$M" "$W/prov.json"; $EV stamp "$W/prov.json" "provenance.subject_digest=$OTHER"
expect_ref "provenance for a different digest" "provenance.subject_digest" chk "$W/prov.json" production "$D"
cp "$M" "$W/ev.json"; $EV stamp "$W/ev.json" 'eval_results.passed=false'
expect_ref "failed evals" "eval_results" chk "$W/ev.json" rc "$D"
cp "$M" "$W/sbom.json"; python3 - "$W/sbom.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); del d["sbom"]; json.dump(d,open(p,"w"))
PY
expect_ref "missing SBOM" "sbom" chk "$W/sbom.json" rc "$D"
cp "$M" "$W/tag.json"; $EV stamp "$W/tag.json" "rc_tag=v1.2.3"
expect_ref "release tag that is not an rc tag" "rc_tag" chk "$W/tag.json" rc "$D"
cp "$M" "$W/blank.json"; $EV stamp "$W/blank.json" 'signoffs.compliance={"by":"","at":""}'
expect_ref "blank approver name" "signoffs.compliance" chk "$W/blank.json" production "$D"
expect_ref "non-release profile has no promotion path" "no rc promotion path" $EV check "$M" --stage rc --profile sandbox --config "$CFG"

echo "== negative: tag and profile rules =="
expect_ref "tag not matching rc pattern" "does not match" python3 -c "
import sys,re; sys.path.insert(0,'$ROOT/tools'); import profile_gates as g
c=g.load('$CFG'); p=c['profiles']['release']['promotion']['rc']['tag_pattern']
sys.exit('tag v1.2.3 does not match ' + p) if not re.match(p,'v1.2.3') else sys.exit(0)"
expect_ref "repo name outside the grammar" "" python3 "$ROOT/tools/profile_gates.py" resolve "random-name" --config "$CFG"

[ $fail -eq 0 ] && echo "ALL PROMOTION E2E CHECKS PASSED" || { echo "PROMOTION E2E FAILURES"; exit 1; }
