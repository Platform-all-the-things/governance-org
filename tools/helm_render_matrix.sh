#!/usr/bin/env bash
# Lint, render, schema-validate and policy-check every chart in a repository, for every
# cloud adapter and environment. EKS is in the matrix as render-and-lint only.
#
# Usage: helm_render_matrix.sh <repo-root> <adapters-dir>
# Env:   PROVIDERS (default "local gke aks eks"), K8S_VERSION (default 1.33.0),
#        OUT (default <repo-root>/dist/rendered), NAMESPACE (default foundation-smoke)
# Needs: helm, kubeconform, python3 with PyYAML.
set -euo pipefail
ROOT="$(cd "${1:?repo root}" && pwd)"
ADAPTERS="$(cd "${2:?adapters dir}" && pwd)"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PROVIDERS="${PROVIDERS:-local gke aks eks}"
K8S_VERSION="${K8S_VERSION:-1.33.0}"
OUT="${OUT:-$ROOT/dist/rendered}"
NAMESPACE="${NAMESPACE:-foundation-smoke}"
mkdir -p "$OUT"
fail=0

python3 "$HERE/lint/helm_policy.py" charts "$ROOT" || fail=1

for chart in "$ROOT"/charts/*/; do
  chart="${chart%/}"; name="$(basename "$chart")"
  [ -f "$chart/Chart.yaml" ] || continue
  if grep -Eq '^type:[[:space:]]*library' "$chart/Chart.yaml"; then
    if helm lint --strict "$chart" >/dev/null; then echo "ok   lint      $name (library)"
    else echo "FAIL lint      $name (library)"; fail=1; fi
    continue
  fi
  if grep -q '^dependencies:' "$chart/Chart.yaml"; then helm dependency build "$chart" >/dev/null; fi
  envs="-"
  if ls "$chart"/values-*.yaml >/dev/null 2>&1; then envs="local staging production"; fi
  for p in $PROVIDERS; do
    [ -f "$ADAPTERS/$p/values.yaml" ] || { echo "FAIL adapter    $p has no values.yaml"; fail=1; continue; }
    for e in $envs; do
      args=(-f "$ADAPTERS/$p/values.yaml")
      label="default"
      if [ "$e" != "-" ]; then args+=(-f "$chart/values-$e.yaml"); label="$e"; fi
      tag="$name/$p/$label"
      file="$OUT/${name}_${p}_${label}.yaml"
      if ! helm lint --strict "$chart" "${args[@]}" >/dev/null; then
        helm lint --strict "$chart" "${args[@]}" || true
        echo "FAIL lint      $tag"; fail=1; continue
      fi
      if ! helm template "$name" "$chart" --namespace "$NAMESPACE" "${args[@]}" > "$file"; then
        echo "FAIL template  $tag"; fail=1; continue
      fi
      if ! kubeconform -strict -summary -kubernetes-version "$K8S_VERSION" "$file" >/dev/null; then
        kubeconform -strict -kubernetes-version "$K8S_VERSION" "$file" || true
        echo "FAIL schema    $tag"; fail=1; continue
      fi
      if ! python3 "$HERE/lint/helm_policy.py" manifests "$file" >/dev/null; then
        python3 "$HERE/lint/helm_policy.py" manifests "$file" || true
        echo "FAIL policy    $tag"; fail=1; continue
      fi
      echo "ok   validate  $tag"
    done
  done
done
echo "render-matrix: $([ $fail = 0 ] && echo ok || echo FAIL)"
exit $fail
